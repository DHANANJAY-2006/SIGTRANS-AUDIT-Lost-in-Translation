"""Differential Comparator, Divergence Taxonomy, and Gate 1 Summary (E2, E4-E7)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _load_map(path: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            out[rec["rule_key"]] = rec
    return out


def classify_divergence(
    engine: str,
    rule_rec: dict[str, Any],
    oracle_rec: dict[str, Any],
    engine_rec: dict[str, Any],
    fn_ids: list[str],
    fp_ids: list[str],
    events_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Classify a rule/engine divergence into primary (A/B/C) and secondary classes."""
    strata = set(rule_rec.get("strata", []))
    q = str(engine_rec.get("compiled_query", ""))
    reasons = oracle_rec.get("reasons_sample", {})
    sample_id = (fn_ids or fp_ids)[0]
    ev = events_by_id.get(sample_id, {})
    ev_reasons = set(reasons.get(sample_id, []))

    # Determine secondary semantic class
    secondary = "other_semantic"
    root_cause = "Class B"  # Default conservative unless clear compiler bug or spec ambiguity

    import re as _re
    has_regex_query = bool(_re.search(r"\bREGEXP\b|\|\s*regex\b|\|\s*rex\b|/\.\*", q))
    has_sqlite_case_eq = (engine == "sqlite") and bool(_re.search(r"\b[A-Za-z0-9_]+='[^']*'", q))

    if "regex_word_boundary" in strata or ("\\b" in q and engine == "opensearch_ci"):
        secondary = "regex_dialect"
        root_cause = "Class B"
    elif engine == "sqlite" and "Initiated='true'" in q:
        secondary = "bool_string_coercion"
        root_cause = "Class C"
    elif "cidr" in strata or "cidr" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "cidr_ip"
        if engine == "sqlite":
            root_cause = "Class A"  # LIKE prefix approximation
        elif engine == "opensearch_ci":
            root_cause = "Class A"  # Escaped literal string on keyword instead of IP/range query
        else:
            root_cause = "Class B"
    elif "fieldref" in strata or "fieldref" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "field_reference"
        root_cause = "Class B"
    elif "array_null" in strata or any(isinstance(v, list) for k, v in ev.items() if k not in ("event_id", "event_ts")):
        secondary = "array_semantics"
        if engine == "sqlite":
            root_cause = "Class B"
        else:
            root_cause = "Class C"
    elif has_sqlite_case_eq:
        secondary = "case_sensitivity"
        root_cause = "Class A"
    elif "regex" in strata or has_regex_query:
        secondary = "regex_dialect"
        if engine == "opensearch_ci" and ("\\s" in q or "\\d" in q or "\\w" in q):
            root_cause = "Class A"
        elif engine == "opensearch_ci":
            root_cause = "Class B"
        elif engine == "splunk" and any("\n" in str(v) for v in ev.values() if isinstance(v, str)):
            root_cause = "Class B"
        else:
            root_cause = "Class A"
    elif "MISSING_FIELD" in ev_reasons or "NULL_VALUE" in ev_reasons or "EMPTY_STRING" in ev_reasons or "null" in strata or "NOT OriginalFileName=*" in q or "NOT Image=*" in q or "NOT ParentImage=*" in q:
        secondary = "null_missing_empty_negation"
        if engine == "splunk":
            root_cause = "Class A"
        elif engine == "sqlite":
            root_cause = "Class C"
        elif engine == "opensearch_ci":
            root_cause = "Class C"
        else:
            root_cause = "Class B"
    elif engine == "splunk" and " IN (" in q and "*-" in q:
        secondary = "wildcard_token_boundary"
        root_cause = "Class B"
    elif any("\n" in str(v) for v in ev.values() if isinstance(v, str)) or "wildcard_newline_dotall" in strata:
        secondary = "wildcard_newline"
        root_cause = "Class B"
    elif "unicode_casefold" in strata or any(any(ord(ch) > 127 for ch in str(v)) for v in ev.values() if isinstance(v, str)):
        secondary = "case_unicode"
        root_cause = "Class B"
    elif "case_sensitive_modifier" in strata or "cased" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "case_sensitivity"
        root_cause = "Class B"
    elif "windash" in strata or "windash" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "modifier_composition"
        root_cause = "Class A"
    elif "\\\\" in q or "\\" in str(ev.values()):
        secondary = "escaping_backslash"
        root_cause = "Class A"
    elif "negation" in strata or "NOT" in q.upper():
        secondary = "negation_three_valued"
        root_cause = "Class B"

    return {
        "primary_root_cause": root_cause,
        "secondary_class": secondary,
        "sample_event_id": sample_id,
        "oracle_reasons": sorted(ev_reasons),
    }


def analyze_all(results_dir: Path, batch_path: Path, *, suffix: str = "") -> dict[str, Any]:
    events_by_id = {
        ev["event_id"]: ev
        for ev in (json.loads(l) for l in batch_path.read_text(encoding="utf-8").splitlines() if l.strip())
    }
    oracle = _load_map(results_dir / f"raw_oracle{suffix}.jsonl")
    engines = {
        name: _load_map(results_dir / f"raw_{name}{suffix}.jsonl")
        for name in ("sqlite", "opensearch_ci", "opensearch_strict", "opensearch_default", "splunk")
        if (results_dir / f"raw_{name}{suffix}.jsonl").exists()
    }

    divergences: list[dict[str, Any]] = []
    real_rule_divergent_set: set[str] = set()
    real_pairs = 0
    probe_pairs = 0
    classes_seen_real: set[str] = set()
    classes_seen_all: set[str] = set()
    per_engine_counts: dict[str, dict[str, int]] = {}

    for eng_name, eng_map in engines.items():
        real_div = 0
        real_fn = 0
        real_fp = 0
        real_err = 0
        real_activated = 0
        probe_div = 0

        for rkey, o_rec in oracle.items():
            e_rec = eng_map.get(rkey)
            if not e_rec:
                continue
            if o_rec.get("exec_status") != "OK":
                continue

            is_real = o_rec.get("source") == "real_sigmahq"
            if e_rec.get("compile_status") != "OK":
                continue
            if e_rec.get("exec_status") != "OK":
                if is_real:
                    real_err += 1
                continue

            o_set = set(o_rec["matched_ids"])
            e_set = set(e_rec["matched_ids"])
            if is_real and o_set:
                real_activated += 1

            fn_ids = sorted(o_set - e_set)
            fp_ids = sorted(e_set - o_set)
            if not fn_ids and not fp_ids:
                continue

            cls_info = classify_divergence(eng_name, o_rec, o_rec, e_rec, fn_ids, fp_ids, events_by_id)
            rec = {
                "engine": eng_name,
                "rule_key": rkey,
                "title": o_rec.get("title"),
                "source": o_rec.get("source"),
                "strata": o_rec.get("strata", []),
                "fn_count": len(fn_ids),
                "fp_count": len(fp_ids),
                "fn_ids": fn_ids[:10],
                "fp_ids": fp_ids[:10],
                "compiled_query": e_rec.get("compiled_query"),
                **cls_info,
            }
            divergences.append(rec)
            classes_seen_all.add(cls_info["secondary_class"])

            # Always record per-engine counts; only count strict baselines in gate1_strict_mapping_only
            if is_real:
                real_div += 1
                if fn_ids:
                    real_fn += 1
                if fp_ids:
                    real_fp += 1
                if eng_name not in ("opensearch_default", "opensearch_strict"):
                    real_rule_divergent_set.add(rkey)
                    real_pairs += 1
                    classes_seen_real.add(cls_info["secondary_class"])
            else:
                probe_div += 1
                if eng_name not in ("opensearch_default", "opensearch_strict"):
                    probe_pairs += 1

        per_engine_counts[eng_name] = {
            "real_rules_activated_in_oracle": real_activated,
            "real_rules_divergent": real_div,
            "real_rules_with_fn": real_fn,
            "real_rules_with_fp": real_fp,
            "real_exec_errors": real_err,
            "probe_divergent": probe_div,
        }

    summary = {
        "gate1_strict_mapping_only": {
            "affected_real_rules_unique": len(real_rule_divergent_set),
            "affected_real_rule_backend_pairs": real_pairs,
            "divergence_classes_real": sorted(classes_seen_real),
            "divergence_classes_all": sorted(classes_seen_all),
            "probe_divergent_pairs": probe_pairs,
        },
        "per_engine": per_engine_counts,
    }

    (results_dir / f"differential_divergences{suffix}.jsonl").write_text(
        "\n".join(json.dumps(d, ensure_ascii=False) for d in divergences) + "\n",
        encoding="utf-8",
    )
    (results_dir / f"differential_summary{suffix}.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--batch", default="data/canonical_batch_v2.jsonl")
    p.add_argument("--suffix", default="")
    a = p.parse_args()
    print(json.dumps(analyze_all(Path("results"), Path(a.batch), suffix=a.suffix), indent=2))
