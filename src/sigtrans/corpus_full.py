"""Build exhaustive 2,393-rule schema-covered corpus and synthesized canonical batch."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sigma.rule import SigmaRule

from sigtrans.corpus import FIXED_TS, build_canonical_event_batch, validate_event_against_schema
from sigtrans.oracle import ReferenceOracle, canonical_json_hash
from sigtrans.witness_synth import _collect_assignments


def main() -> None:
    schema_p = Path("schema/canonical_schema_v1.json")
    schema_fields = json.loads(schema_p.read_text(encoding="utf-8"))["fields"]
    allowed_fields = set(schema_fields.keys())
    sigma_root = Path("data/raw_corpus/sigma")
    oracle = ReferenceOracle()

    full_rules: list[dict[str, Any]] = []
    with Path("results/e1_compile_matrix/e1_compile_matrix.jsonl").open(encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("kind") != "single_event":
                continue
            rfields = set(rec["features"]["fields"])
            if not rfields.issubset(allowed_fields):
                continue
            ok_backends = [b for b, c in rec["compiled"].items() if c.get("status") == "OK"]
            if len(ok_backends) < 2:
                continue
            rec["strata"] = rec["features"].get("modifiers", [])[:]
            for k in ("has_null", "has_empty_str", "has_regex", "has_wildcard", "has_negation"):
                if rec["features"].get(k):
                    rec["strata"].append(k.replace("has_", ""))
            full_rules.append(rec)

    out_corpus = Path("results/e2_corpus_full.jsonl")
    out_corpus.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in full_rules) + "\n", encoding="utf-8")

    # Deduplicated event synthesis across all 2,393 rules
    events: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()

    def _add(payload: dict[str, Any]) -> None:
        p_clean = {k: v for k, v in payload.items() if k not in ("event_id", "event_ts")}
        h = canonical_json_hash(p_clean)
        if h in seen_hashes:
            return
        seen_hashes.add(h)
        idx = len(events)
        doc = {"event_id": f"ev_full_{idx:04d}", "event_ts": FIXED_TS}
        doc.update(p_clean)
        validate_event_against_schema(doc, schema_fields)
        events.append(doc)

    for ev in build_canonical_event_batch(schema_p):
        _add(ev)

    activated = 0
    for rec in full_rules:
        yml = (sigma_root / rec["path"]).read_text(encoding="utf-8", errors="replace")
        rule = SigmaRule.from_yaml(yml)
        if not rule.detection.parsed_condition:
            continue
        ast = rule.detection.parsed_condition[0].parsed
        matched_any = False
        for variant in (0, 1, 2, 3):
            ev: dict[str, Any] = {}
            neg_fields: set[str] = set()
            _collect_assignments(ast, schema_fields, ev, neg_fields, variant=variant)
            if not ev:
                continue
            cands = [ev]
            if neg_fields:
                ev_null = dict(ev)
                for nf in neg_fields:
                    if schema_fields.get(nf, {}).get("nullable", True):
                        ev_null[nf] = None
                cands.append(ev_null)
            for cand in cands:
                try:
                    validate_event_against_schema({"event_id": "t", "event_ts": FIXED_TS, **cand}, schema_fields)
                except ValueError:
                    continue
                if oracle.evaluate_rule(rule, cand).matched:
                    _add(cand)
                    matched_any = True
                    break
        if matched_any:
            activated += 1

    out_batch = Path("data/canonical_batch_full.jsonl")
    out_batch.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "full_schema_covered_rules": len(full_rules),
                "activated_rules_approx": activated,
                "canonical_batch_full_events": len(events),
                "batch_hash": canonical_json_hash(events),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
