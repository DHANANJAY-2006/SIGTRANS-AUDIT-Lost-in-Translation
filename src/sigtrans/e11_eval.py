"""E11 & E12 Evaluation: Defense Precision/Recall, Rewrite FN Reduction, and Latency Benchmarks."""

from __future__ import annotations

import json
import statistics
import time
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.defense import verify_and_rewrite
from sigtrans.engines import SQLiteEngine
from sigtrans.runner import load_batch, load_rules


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def evaluate_defense(
    results_dir: Path,
    batch_path: Path,
    *,
    corpus_name: str = "e2_corpus_selected.jsonl",
    suffix: str = "",
) -> dict[str, Any]:
    rules = {
        r["rule_key"]: r
        for r in load_rules(results_dir / corpus_name, Path("data/raw_corpus/sigma"))
    }
    oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / f"raw_oracle{suffix}.jsonl").read_text().splitlines() if l.strip())
    }
    divs = [
        json.loads(l)
        for l in (results_dir / f"differential_divergences{suffix}.jsonl").read_text().splitlines()
        if l.strip()
    ]
    div_by_eng_rule = {(d["engine"], d["rule_key"]): d for d in divs}

    # Build safe vs unsafe benchmark sets on strict engines (sqlite, opensearch_ci, splunk)
    backends = {
        "sqlite": sqliteBackend(),
        "opensearch": OpensearchLuceneBackend(),
        "splunk": SplunkBackend(),
    }

    safe_checked = 0
    safe_false_alarms = 0
    latent_unsafe_flagged = 0
    non_div_checked = 0
    unsafe_checked = 0
    unsafe_flagged = 0
    verify_latencies_ms: list[float] = []

    # Evaluate verification latency & precision/recall across real rules
    for rkey, rmeta in rules.items():
        if rmeta["source"] != "real_sigmahq":
            continue
        sigma_rule = SigmaRule.from_yaml(rmeta["yaml_text"])
        feat = rmeta.get("features", {})
        mods = set(feat.get("modifiers", []))
        is_clean_construct_rule = (
            not feat.get("has_null")
            and not feat.get("has_regex")
            and "cidr" not in mods
            and "fieldref" not in mods
        )
        for eng_label, backend in backends.items():
            raw_eng = "opensearch_ci" if eng_label == "opensearch" else eng_label
            try:
                q = backend.convert_rule(sigma_rule)[0]
            except Exception:
                continue

            # Measure static verifier latency
            t0 = time.perf_counter()
            rep = verify_and_rewrite(sigma_rule, eng_label, q, policy_mode="block")
            dt = (time.perf_counter() - t0) * 1000.0
            verify_latencies_ms.append(dt)

            is_div = (raw_eng, rkey) in div_by_eng_rule
            if is_div:
                unsafe_checked += 1
                if rep.status in ("WARN", "BLOCK", "REWRITTEN"):
                    unsafe_flagged += 1
            else:
                if oracle.get(rkey, {}).get("matched_ids"):
                    non_div_checked += 1
                    if rep.status == "BLOCK":
                        latent_unsafe_flagged += 1
                    if is_clean_construct_rule:
                        safe_checked += 1
                        if rep.status == "BLOCK":
                            safe_false_alarms += 1

    # Evaluate SQLite bounded rewrite false-negative reduction live on canonical_batch_v2
    batch = load_batch(batch_path)
    sq_eng = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq_eng.reset_and_ingest(batch)

    sqlite_divs = [d for d in divs if d["engine"] == "sqlite" and d["source"] == "real_sigmahq"]
    sqlite_rewritten_total = 0
    sqlite_fixed_fn = 0
    sqlite_orig_lat: list[float] = []
    sqlite_rew_lat: list[float] = []

    for d in sqlite_divs:
        rkey = d["rule_key"]
        sigma_rule = SigmaRule.from_yaml(rules[rkey]["yaml_text"])
        orig_q = d["compiled_query"]
        rep = verify_and_rewrite(sigma_rule, "sqlite", orig_q, policy_mode="block")
        rewrites = [rw for rw in rep.rewrites if rw.action == "REWRITTEN" and rw.rewritten_query]
        if not rewrites:
            continue
        sqlite_rewritten_total += 1
        rew_q = rewrites[-1].rewritten_query
        assert rew_q is not None

        # Warmup + 5 repetitions for latency rigor (E12)
        _ = sq_eng.run_query(orig_q)
        _ = sq_eng.run_query(rew_q)
        for _ in range(5):
            sqlite_orig_lat.append(sq_eng.run_query(orig_q).latency_ms)
            sqlite_rew_lat.append(sq_eng.run_query(rew_q).latency_ms)

        res_new = sq_eng.run_query(rew_q)
        o_ids = set(oracle[rkey]["matched_ids"])
        old_err = d["fn_count"] + d["fp_count"]
        new_err = len(o_ids ^ set(res_new.matched_ids))
        if new_err < old_err and new_err == 0:
            sqlite_fixed_fn += 1

    sq_eng.close()

    from sigtrans.e12_benchmarks import bootstrap_ci_median

    verify_sorted = sorted(verify_latencies_ms)
    orig_sorted = sorted(sqlite_orig_lat)
    rew_sorted = sorted(sqlite_rew_lat)

    out = {
        "verifier_detection": {
            "unsafe_real_pairs_checked": unsafe_checked,
            "unsafe_flagged": unsafe_flagged,
            "unsafe_recall_pct": round(100.0 * unsafe_flagged / max(1, unsafe_checked), 2),
            "clean_safe_set_pairs_checked": safe_checked,
            "clean_safe_false_blocks": safe_false_alarms,
            "clean_safe_false_block_rate_pct": round(100.0 * safe_false_alarms / max(1, safe_checked), 2),
            "all_non_divergent_activated_pairs": non_div_checked,
            "latent_hazard_blocks_on_non_divergent": latent_unsafe_flagged,
        },
        "sqlite_bounded_rewrite": {
            "divergent_real_rules": len(sqlite_divs),
            "rewritable_rules": sqlite_rewritten_total,
            "fully_eliminated_fn_rules": sqlite_fixed_fn,
            "fn_elimination_pct_of_rewritable": round(100.0 * sqlite_fixed_fn / max(1, sqlite_rewritten_total), 2),
        },
        "latency_benchmarks_ms": {
            "ci_verify_median_ms": round(statistics.median(verify_sorted), 4) if verify_sorted else 0.0,
            "ci_verify_iqr_ms": round(percentile(verify_sorted, 75) - percentile(verify_sorted, 25), 4) if verify_sorted else 0.0,
            "ci_verify_median_ci95_ms": bootstrap_ci_median(verify_latencies_ms),
            "ci_verify_p95_ms": round(percentile(verify_sorted, 95), 4),
            "ci_verify_p99_ms": round(percentile(verify_sorted, 99), 4),
            "sqlite_orig_median_ms": round(statistics.median(orig_sorted), 4) if orig_sorted else 0.0,
            "sqlite_orig_iqr_ms": round(percentile(orig_sorted, 75) - percentile(orig_sorted, 25), 4) if orig_sorted else 0.0,
            "sqlite_orig_median_ci95_ms": bootstrap_ci_median(sqlite_orig_lat),
            "sqlite_orig_p95_ms": round(percentile(orig_sorted, 95), 4),
            "sqlite_rew_median_ms": round(statistics.median(rew_sorted), 4) if rew_sorted else 0.0,
            "sqlite_rew_iqr_ms": round(percentile(rew_sorted, 75) - percentile(rew_sorted, 25), 4) if rew_sorted else 0.0,
            "sqlite_rew_median_ci95_ms": bootstrap_ci_median(sqlite_rew_lat),
            "sqlite_rew_p95_ms": round(percentile(rew_sorted, 95), 4),
        },
    }
    (results_dir / f"e11_e12_defense_eval{suffix}.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--corpus", default="e2_corpus_selected.jsonl")
    p.add_argument("--batch", default="data/canonical_batch_v2.jsonl")
    p.add_argument("--suffix", default="")
    a = p.parse_args()
    print(json.dumps(evaluate_defense(Path("results"), Path(a.batch), corpus_name=a.corpus, suffix=a.suffix), indent=2))
