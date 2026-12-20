"""Full-corpus E11 sweep of OpenSearch `.keyword` bounded rewrite across all 1,282 default-mapping divergences."""

from __future__ import annotations

import json
import re
import statistics
from pathlib import Path
from typing import Any

from sigtrans.e11_eval import percentile
from sigtrans.e12_benchmarks import bootstrap_ci_median
from sigtrans.engines import OpenSearchEngine
from sigtrans.runner import load_batch


def rewrite_to_dot_keyword(q_str: str, string_fields: list[str]) -> str:
    """Rewrite un-suffixed string/keyword field prefixes `Field:` -> `Field.keyword:`."""
    out = q_str
    for fld in string_fields:
        out = re.sub(rf"\b{re.escape(fld)}:", f"{fld}.keyword:", out)
    return out


def run_full_default_sweep(results_dir: Path, batch_path: Path) -> dict[str, Any]:
    schema = json.loads(Path("schema/canonical_schema_v1.json").read_text())["fields"]
    string_fields = [
        k for k, v in schema.items()
        if k not in ("event_id", "event_ts") and v["type"] in ("keyword", "string")
    ]

    batch = load_batch(batch_path)
    raw_oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_oracle_full.jsonl").read_text().splitlines() if l.strip())
    }
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip() and l
    ]
    def_divs = [
        d for d in divs
        if d["engine"] == "opensearch_default" and d["source"] == "real_sigmahq"
    ]

    os_def = OpenSearchEngine(
        index_name="sigtrans_default_v1",
        mapping_path=Path("mappings/opensearch_default_v1.json"),
    )
    os_def.reset_and_ingest(batch)

    tested = 0
    unrewritable = 0
    fn_reduced = 0
    fp_eliminated = 0
    err_reduced = 0
    exact_zero_err = 0
    unchanged_err = 0
    worsened_err = 0
    exec_errors = 0
    orig_lats: list[float] = []
    rew_lats: list[float] = []
    residual_samples: list[dict[str, Any]] = []

    for d in def_divs:
        rkey = d["rule_key"]
        dsl_orig = d["compiled_query"]
        q_str = dsl_orig["query"]["bool"]["must"][0]["query_string"]["query"]
        q_rew = rewrite_to_dot_keyword(q_str, string_fields)
        if q_rew == q_str:
            unrewritable += 1
            continue
        tested += 1
        dsl_rew = {"query": {"bool": {"must": [{"query_string": {"query": q_rew, "analyze_wildcard": True}}]}}}
        r_orig = os_def.run_dsl_query(dsl_orig)
        r_rew = os_def.run_dsl_query(dsl_rew)
        if r_rew.status != "OK":
            exec_errors += 1
            continue
        orig_lats.append(r_orig.latency_ms)
        rew_lats.append(r_rew.latency_ms)

        o_ids = set(raw_oracle[rkey]["matched_ids"])
        old_fn = d["fn_count"]
        old_fp = d["fp_count"]
        old_err = old_fn + old_fp

        new_ids = set(r_rew.matched_ids)
        new_fn = len(o_ids - new_ids)
        new_fp = len(new_ids - o_ids)
        new_err = new_fn + new_fp

        if new_fn < old_fn:
            fn_reduced += 1
        if old_fp > 0 and new_fp < old_fp:
            fp_eliminated += 1
        if new_err < old_err:
            err_reduced += 1
        elif new_err == old_err:
            unchanged_err += 1
        else:
            worsened_err += 1
        if new_err == 0:
            exact_zero_err += 1
        elif len(residual_samples) < 12:
            residual_samples.append(
                {
                    "rule_key": rkey,
                    "old_fn": old_fn,
                    "new_fn": new_fn,
                    "old_fp": old_fp,
                    "new_fp": new_fp,
                }
            )

    out = {
        "total_default_divergent_real_rules": len(def_divs),
        "rewritable_tested": tested,
        "unrewritable_skipped": unrewritable,
        "exec_errors": exec_errors,
        "fn_reduced_rules": fn_reduced,
        "fp_reduced_rules": fp_eliminated,
        "total_error_reduced_rules": err_reduced,
        "partial_error_reduced_rules": err_reduced - exact_zero_err,
        "unchanged_error_rules": unchanged_err,
        "worsened_error_rules": worsened_err,
        "total_error_reduced_pct": round(100.0 * err_reduced / max(1, tested), 2),
        "exact_zero_error_rules": exact_zero_err,
        "exact_zero_error_pct": round(100.0 * exact_zero_err / max(1, tested), 2),
        "orig_median_ms": round(statistics.median(orig_lats), 3) if orig_lats else 0.0,
        "orig_median_ci95_ms": bootstrap_ci_median(orig_lats),
        "orig_p95_ms": round(percentile(sorted(orig_lats), 95), 3) if orig_lats else 0.0,
        "rew_median_ms": round(statistics.median(rew_lats), 3) if rew_lats else 0.0,
        "rew_median_ci95_ms": bootstrap_ci_median(rew_lats),
        "rew_p95_ms": round(percentile(sorted(rew_lats), 95), 3) if rew_lats else 0.0,
        "residual_nonzero_samples": residual_samples,
    }
    (results_dir / "e11_opensearch_default_full_sweep.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    print(json.dumps(run_full_default_sweep(Path("results"), Path("data/canonical_batch_full.jsonl")), indent=2))
