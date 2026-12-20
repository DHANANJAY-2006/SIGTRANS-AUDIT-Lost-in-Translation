"""E12 Statistical Rigor: Compile time, volume scaling, warm/cold cache, storage, & 95% CIs."""

from __future__ import annotations

import json
import platform
import random
import resource
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.defense import verify_and_rewrite
from sigtrans.e11_eval import percentile
from sigtrans.engines import SQLiteEngine
from sigtrans.runner import load_batch, load_rules


def bootstrap_ci_median(vals: list[float], n_boot: int = 400, seed: int = 42) -> list[float]:
    if not vals:
        return [0.0, 0.0]
    rng = random.Random(seed)
    n = len(vals)
    meds = sorted(statistics.median(rng.choices(vals, k=n)) for _ in range(n_boot))
    lo = meds[int(0.025 * (n_boot - 1))]
    hi = meds[int(0.975 * (n_boot - 1))]
    return [round(lo, 4), round(hi, 4)]


def run_e12(
    results_dir: Path,
    batch_path: Path,
    corpus_path: Path | None = None,
) -> dict[str, Any]:
    c_path = corpus_path or (
        results_dir / "e2_corpus_full.jsonl"
        if (results_dir / "e2_corpus_full.jsonl").exists()
        else results_dir / "e2_corpus_selected.jsonl"
    )
    rules_meta = [
        r for r in load_rules(c_path, Path("data/raw_corpus/sigma"))
        if r["source"] == "real_sigmahq"
    ]
    sigma_rules = [SigmaRule.from_yaml(r["yaml_text"]) for r in rules_meta]

    # 1. Compile time + CI verify time across backends
    backends = {
        "opensearch": OpensearchLuceneBackend(),
        "splunk": SplunkBackend(),
        "sqlite": sqliteBackend(),
    }
    compile_stats: dict[str, Any] = {}
    for bname, backend in backends.items():
        lats: list[float] = []
        ver_lats: list[float] = []
        for sr in sigma_rules:
            t0 = time.perf_counter()
            try:
                q = backend.convert_rule(sr)[0]
            except Exception:
                continue
            dt_c = (time.perf_counter() - t0) * 1000.0
            lats.append(dt_c)
            t1 = time.perf_counter()
            _ = verify_and_rewrite(sr, bname, q, policy_mode="block")
            ver_lats.append((time.perf_counter() - t1) * 1000.0)
        s_lats = sorted(lats)
        s_ver = sorted(ver_lats)
        compile_stats[bname] = {
            "n_rules": len(s_lats),
            "compile_median_ms": round(statistics.median(s_lats), 4),
            "compile_p95_ms": round(percentile(s_lats, 95), 4),
            "compile_median_95ci_ms": bootstrap_ci_median(s_lats),
            "verify_median_ms": round(statistics.median(s_ver), 4),
            "verify_median_95ci_ms": bootstrap_ci_median(s_ver),
            "verify_p95_ms": round(percentile(s_ver, 95), 4),
            "verify_p99_ms": round(percentile(s_ver, 99), 4),
        }

    # 2. Event volume scaling & warm/cold cache + DB size on SQLite
    base_batch = load_batch(batch_path)
    sample_queries = []
    sq_b = sqliteBackend()
    for sr in sigma_rules[:20]:
        try:
            q = sq_b.convert_rule(sr)[0]
            q_rew = verify_and_rewrite(sr, "sqlite", q, policy_mode="block").rewrites
            rew = q_rew[-1].rewritten_query if q_rew and q_rew[-1].rewritten_query else q
            sample_queries.append((q, rew))
        except Exception:
            continue

    scaling_stats: list[dict[str, Any]] = []
    for target_n in (100, 500, 1000, 5000):
        scaled_events = []
        for i in range(target_n):
            ev = dict(base_batch[i % len(base_batch)])
            ev["event_id"] = f"scale_{target_n}_{i:05d}"
            scaled_events.append(ev)
        db_file = results_dir / f"tmp_scale_{target_n}.sqlite"
        if db_file.exists():
            db_file.unlink()
        eng = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"), db_path=str(db_file))
        eng.reset_and_ingest(scaled_events)
        db_bytes = db_file.stat().st_size

        cold_orig, warm_orig, cold_rew, warm_rew = [], [], [], []
        for q_o, q_r in sample_queries:
            cold_orig.append(eng.run_query(q_o).latency_ms)
            cold_rew.append(eng.run_query(q_r).latency_ms)
            for _ in range(5):
                warm_orig.append(eng.run_query(q_o).latency_ms)
                warm_rew.append(eng.run_query(q_r).latency_ms)
        eng.close()
        db_file.unlink(missing_ok=True)
        scaling_stats.append(
            {
                "event_count": target_n,
                "sqlite_db_bytes": db_bytes,
                "cold_orig_median_ms": round(statistics.median(cold_orig), 4),
                "warm_orig_median_ms": round(statistics.median(warm_orig), 4),
                "warm_orig_iqr_ms": round(percentile(sorted(warm_orig), 75) - percentile(sorted(warm_orig), 25), 4),
                "warm_orig_ci95_ms": bootstrap_ci_median(warm_orig),
                "warm_orig_p95_ms": round(percentile(sorted(warm_orig), 95), 4),
                "cold_rew_median_ms": round(statistics.median(cold_rew), 4),
                "warm_rew_median_ms": round(statistics.median(warm_rew), 4),
                "warm_rew_iqr_ms": round(percentile(sorted(warm_rew), 75) - percentile(sorted(warm_rew), 25), 4),
                "warm_rew_ci95_ms": bootstrap_ci_median(warm_rew),
                "warm_rew_p95_ms": round(percentile(sorted(warm_rew), 95), 4),
            }
        )

    raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS ru_maxrss is in bytes; Linux ru_maxrss is in KiB
    rss_kb = round(raw_rss / 1024.0, 1) if sys.platform == "darwin" else float(raw_rss)
    out = {
        "hardware_note": (
            f"Apple M1 {platform.machine()}, {sys.platform}, 8GB unified RAM; "
            f"max_rss_kb={rss_kb:.1f} ({rss_kb / 1024.0:.2f} MiB)"
        ),
        "runner_max_rss_kb": rss_kb,
        "runner_max_rss_mb": round(rss_kb / 1024.0, 2),
        "compile_and_verify_benchmarks": compile_stats,
        "sqlite_volume_scaling_and_cache": scaling_stats,
    }
    (results_dir / "e12_full_benchmarks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    b = Path("data/canonical_batch_full.jsonl") if Path("data/canonical_batch_full.jsonl").exists() else Path("data/canonical_batch_v2.jsonl")
    print(json.dumps(run_e12(Path("results"), b), indent=2))
