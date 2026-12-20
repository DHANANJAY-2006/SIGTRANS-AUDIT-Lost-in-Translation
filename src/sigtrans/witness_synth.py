"""AST-guided collector-feasible event synthesizer for real SigmaHQ rules (E2, E4-E7)."""

from __future__ import annotations

import ipaddress
import json
import re
import re._parser as re_parser
from pathlib import Path
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from sigtrans.corpus import FIXED_TS, validate_event_against_schema
from sigtrans.oracle import ReferenceOracle, canonical_json_hash


def _synth_string(s: SigmaString, field_name: str, *, case_flip: bool = False, newline: bool = False) -> str:
    """Turn a SigmaString (with SpecialChars wildcards) into a realistic concrete string."""
    parts: list[str] = []
    for i, item in enumerate(s.s):
        if item == SpecialChars.WILDCARD_MULTI:
            if i == 0 and field_name in ("Image", "ParentImage", "ImageLoaded", "TargetFilename"):
                parts.append("C:\\Windows\\System32\\")
            elif i == 0 and field_name in ("TargetObject",):
                parts.append("HKLM\\Software\\")
            elif newline:
                parts.append("line1\nline2_")
            else:
                parts.append("arg_")
        elif item == SpecialChars.WILDCARD_SINGLE:
            parts.append("x")
        elif isinstance(item, str):
            parts.append(item.swapcase() if case_flip else item)
    val = "".join(parts)
    return val


def _sample_regex_ast(parsed: Any, depth: int = 0) -> str:
    if depth > 12:
        return ""
    out: list[str] = []
    for op, av in parsed:
        name = op.name if hasattr(op, "name") else str(op)
        if name == "LITERAL":
            out.append(chr(av))
        elif name == "NOT_LITERAL":
            out.append("a" if chr(av) != "a" else "b")
        elif name == "ANY":
            out.append("x")
        elif name == "IN":
            chosen = None
            negate = False
            for sub_op, sub_av in av:
                sn = sub_op.name if hasattr(sub_op, "name") else str(sub_op)
                if sn == "NEGATE":
                    negate = True
                elif sn == "LITERAL" and chosen is None:
                    chosen = chr(sub_av)
                elif sn == "RANGE" and chosen is None:
                    chosen = chr(sub_av[0])
                elif sn == "CATEGORY" and chosen is None:
                    cn = sub_av.name if hasattr(sub_av, "name") else str(sub_av)
                    if "DIGIT" in cn:
                        chosen = "5"
                    elif "SPACE" in cn:
                        chosen = " "
                    else:
                        chosen = "a"
            out.append("z" if negate else (chosen or "a"))
        elif name == "CATEGORY":
            cn = av.name if hasattr(av, "name") else str(av)
            if "DIGIT" in cn:
                out.append("5")
            elif "SPACE" in cn:
                out.append(" ")
            elif "WORD" in cn and "NOT" not in cn:
                out.append("a")
            else:
                out.append("")
        elif name == "SUBPATTERN":
            out.append(_sample_regex_ast(av[-1], depth + 1))
        elif name == "BRANCH":
            if av[1]:
                out.append(_sample_regex_ast(av[1][0], depth + 1))
        elif name in ("MAX_REPEAT", "MIN_REPEAT"):
            lo, hi, sub = av
            reps = max(1, lo) if lo > 0 else 1
            reps = min(reps, 5)
            for _ in range(reps):
                out.append(_sample_regex_ast(sub, depth + 1))
        elif name == "AT":
            cn = av.name if hasattr(av, "name") else str(av)
            if "BOUNDARY" in cn and "NOT" not in cn:
                out.append(" ")
    return "".join(out)


def _synth_regex_sample(pat: str, newline: bool = False) -> str:
    try:
        parsed = re_parser.parse(pat)
        s = _sample_regex_ast(parsed)
        if re.search(pat, s) is not None:
            return s if not newline else f"{s}\nline2"
    except Exception:
        pass
    cleaned = re.sub(r"[\^\$]", "", pat)
    cleaned = cleaned.replace(".*", " sample ").replace(".+", " sample ")
    cleaned = cleaned.replace("\\b", " ").replace("\\s", " ").replace("\\d", "1")
    cleaned = re.sub(r"\\(.)", r"\1", cleaned)
    return cleaned if not newline else f"{cleaned}\nline2"


def _synth_value(expected: Any, field_name: str, schema_spec: dict[str, Any], variant: int = 0) -> Any:
    ftype = schema_spec.get("type", "keyword")
    if isinstance(expected, SigmaExpansion):
        return _synth_value(expected.values[0], field_name, schema_spec, variant)
    if isinstance(expected, SigmaNull):
        return None if variant % 2 == 0 else "__MISSING__"
    if isinstance(expected, SigmaExists):
        return "present_val" if expected.exists else "__MISSING__"
    if isinstance(expected, SigmaBool):
        return expected.boolean
    if isinstance(expected, SigmaNumber):
        return expected.number
    if isinstance(expected, SigmaCompareExpression):
        n = int(expected.number.number)
        if expected.op.name in ("GT", "GTE"):
            return n + 1
        return max(0, n - 1)
    if isinstance(expected, SigmaCIDRExpression):
        net = ipaddress.ip_network(expected.cidr, strict=False)
        return str(net.network_address + 1 if net.num_addresses > 2 else net.network_address)
    if isinstance(expected, SigmaCasedString):
        return _synth_string(expected, field_name, case_flip=False)
    if isinstance(expected, SigmaString):
        raw = _synth_string(expected, field_name, case_flip=(variant == 1), newline=(variant == 2))
        if ftype == "integer":
            try:
                return int(raw)
            except ValueError:
                return 1
        if ftype == "boolean":
            return raw.lower() == "true"
        if ftype == "array<string>":
            return [raw, "extra_tag"]
        return raw
    if isinstance(expected, SigmaRegularExpression):
        return _synth_regex_sample(str(expected.regexp), newline=(variant == 2))
    return "sample"


def _strip_outer_wildcards(s: SigmaString, *, case_flip: bool = False, newline: bool = False) -> tuple[bool, bool, str]:
    """Return (has_leading_wild, has_trailing_wild, core_concrete_text) for a SigmaString."""
    items = list(s.s)
    lead = bool(items and items[0] == SpecialChars.WILDCARD_MULTI)
    trail = bool(items and items[-1] == SpecialChars.WILDCARD_MULTI)
    core_items = items[1:] if lead else items
    if trail and core_items:
        core_items = core_items[:-1]
    parts: list[str] = []
    for item in core_items:
        if item == SpecialChars.WILDCARD_MULTI:
            parts.append("line1\nline2_" if newline else "arg_")
        elif item == SpecialChars.WILDCARD_SINGLE:
            parts.append("x")
        elif isinstance(item, str):
            parts.append(item.swapcase() if case_flip else item)
    return lead, trail, "".join(parts)


def _merge_field_strings(
    existing: str,
    expected: SigmaString,
    field_name: str,
    *,
    case_flip: bool = False,
    newline: bool = False,
) -> str:
    """Combine multiple conjunctive SigmaString constraints on the same string field."""
    lead, trail, core = _strip_outer_wildcards(expected, case_flip=case_flip, newline=newline)
    if not core:
        return existing
    if core.casefold() in existing.casefold():
        return existing
    if not lead and trail:
        # startswith constraint: prepend cleanly
        sep = "" if (core.endswith(("\\", "/")) or existing.startswith(("\\", "/"))) else " "
        return f"{core}{sep}{existing}"
    if lead and not trail:
        # endswith constraint: append cleanly
        sep = "" if (existing.endswith(("\\", "/")) or core.startswith(("\\", "/"))) else " "
        return f"{existing}{sep}{core}"
    if lead and trail:
        # contains constraint: insert inside existing string so outer prefix/suffix remain intact
        if "\\" in existing:
            head, tail = existing.rsplit("\\", 1)
            return f"{head}\\{core}_{tail}"
        if "/" in existing:
            head, tail = existing.rsplit("/", 1)
            return f"{head}/{core}_{tail}"
        if "." in existing and " " not in existing:
            head, tail = existing.rsplit(".", 1)
            return f"{head}_{core}.{tail}"
        return f"{existing} {core}"
    return existing


def _collect_assignments(
    node: Any,
    schema_fields: dict[str, Any],
    ev: dict[str, Any],
    neg_fields: set[str],
    variant: int = 0,
    in_neg: bool = False,
) -> None:
    if isinstance(node, ConditionAND):
        # Process exact/startswith/endswith constraints first, then contains so prefixes/suffixes stay anchored
        def _sort_key(a: Any) -> int:
            if isinstance(a, ConditionFieldEqualsValueExpression) and isinstance(a.value, SigmaString):
                s = a.value.s
                if s and s[0] != SpecialChars.WILDCARD_MULTI:
                    return 0
                if s and s[-1] != SpecialChars.WILDCARD_MULTI:
                    return 1
                return 2
            return 3

        for a in sorted(node.args, key=_sort_key):
            _collect_assignments(a, schema_fields, ev, neg_fields, variant, in_neg)
    elif isinstance(node, ConditionOR):
        if node.args:
            idx = variant % len(node.args)
            _collect_assignments(node.args[idx], schema_fields, ev, neg_fields, variant, in_neg)
    elif isinstance(node, ConditionNOT):
        for a in node.args:
            _collect_assignments(a, schema_fields, ev, neg_fields, variant, True)
    elif isinstance(node, ConditionFieldEqualsValueExpression):
        if in_neg:
            neg_fields.add(node.field)
            return
        spec = schema_fields.get(node.field)
        if not spec or spec["type"] == "object":
            return
        if isinstance(node.value, SigmaFieldReference):
            val = ev.get(node.value.field, "C:\\Windows\\System32\\cmd.exe")
            ev[node.field] = val
            ev.setdefault(node.value.field, val)
            return
        val = _synth_value(node.value, node.field, spec, variant)
        if val == "__MISSING__":
            ev.pop(node.field, None)
        elif node.field not in ev:
            ev[node.field] = val
        elif (
            isinstance(ev[node.field], str)
            and isinstance(val, str)
            and isinstance(node.value, SigmaString)
            and not isinstance(node.value, SigmaCasedString)
        ):
            ev[node.field] = _merge_field_strings(
                ev[node.field],
                node.value,
                node.field,
                case_flip=(variant == 1),
                newline=(variant == 2),
            )
    elif isinstance(node, ConditionValueExpression):
        if not in_neg and isinstance(node.value, SigmaString):
            txt = _synth_string(node.value, "CommandLine")
            ev["CommandLine"] = (ev.get("CommandLine", "") + " " + txt).strip()


def build_synthesized_batch(
    corpus_path: Path,
    sigma_root: Path,
    schema_json: Path,
    base_batch_path: Path,
    out_batch_path: Path,
) -> dict[str, Any]:
    schema_fields = json.loads(schema_json.read_text(encoding="utf-8"))["fields"]
    oracle = ReferenceOracle()

    events: list[dict[str, Any]] = []
    seen_payload_hashes: set[str] = set()

    def _add_event(payload: dict[str, Any]) -> None:
        p_clean = {k: v for k, v in payload.items() if k not in ("event_id", "event_ts")}
        h = canonical_json_hash(p_clean)
        if h in seen_payload_hashes:
            return
        seen_payload_hashes.add(h)
        idx = len(events)
        doc = {"event_id": f"ev_syn_{idx:04d}", "event_ts": FIXED_TS}
        doc.update(p_clean)
        validate_event_against_schema(doc, schema_fields)
        events.append(doc)

    # Keep all 112 base events first
    for line in base_batch_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            _add_event(json.loads(line))

    activated_rules = 0
    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        yml = (sigma_root / rec["path"]).read_text(encoding="utf-8", errors="replace")
        rule = SigmaRule.from_yaml(yml)
        if not rule.detection.parsed_condition:
            continue
        ast = rule.detection.parsed_condition[0].parsed
        rule_matched_any = False

        for variant in (0, 1, 2):
            ev: dict[str, Any] = {}
            neg_fields: set[str] = set()
            _collect_assignments(ast, schema_fields, ev, neg_fields, variant=variant)
            if not ev:
                continue
            # Also generate E4 boundary versions for negated OR null-tested fields: missing, null, empty_string
            candidates = [ev]
            null_keys = [k for k, v in ev.items() if v is None]
            for nk in null_keys:
                ev_miss = dict(ev)
                del ev_miss[nk]
                ev_emp = dict(ev)
                if schema_fields.get(nk, {}).get("type") in ("keyword", "string"):
                    ev_emp[nk] = ""
                candidates.extend([ev_miss, ev_emp])
            if neg_fields:
                ev_null = dict(ev)
                ev_empty = dict(ev)
                for nf in neg_fields:
                    spec = schema_fields.get(nf)
                    if spec and spec.get("nullable", True):
                        ev_null[nf] = None
                    if spec and spec["type"] in ("keyword", "string"):
                        ev_empty[nf] = ""
                candidates.extend([ev_null, ev_empty])
                if "DestinationIp" in neg_fields and "DestinationIp" not in ev:
                    ev_pub = dict(ev)
                    ev_pub["DestinationIp"] = "8.8.8.8"
                    candidates.append(ev_pub)

            for cand in candidates:
                try:
                    validate_event_against_schema({"event_id": "tmp", "event_ts": FIXED_TS, **cand}, schema_fields)
                except ValueError:
                    continue
                res = oracle.evaluate_rule(rule, cand)
                if res.matched:
                    _add_event(cand)
                    rule_matched_any = True
        if rule_matched_any:
            activated_rules += 1

    out_batch_path.parent.mkdir(parents=True, exist_ok=True)
    with out_batch_path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")

    return {
        "total_events": len(events),
        "activated_real_rules": activated_rules,
        "batch_hash": canonical_json_hash(events),
    }


if __name__ == "__main__":
    stats = build_synthesized_batch(
        Path("results/e2_corpus_selected.jsonl"),
        Path("data/raw_corpus/sigma"),
        Path("schema/canonical_schema_v1.json"),
        Path("data/canonical_batch_v1.jsonl"),
        Path("data/canonical_batch_v2.jsonl"),
    )
    print(json.dumps(stats, indent=2))
