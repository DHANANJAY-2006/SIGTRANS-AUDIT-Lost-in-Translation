"""E12 Container Resource Telemetry, Ingestion-Lag Sensitivity, and Splunk Scaling Benchmarks."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

from opensearchpy import helpers as os_helpers
from sigma.backends.splunk import SplunkBackend
from sigma.rule import SigmaRule

from sigtrans.e11_eval import percentile
from sigtrans.e12_benchmarks import bootstrap_ci_median
from sigtrans.engines import OpenSearchEngine, SplunkEngine
from sigtrans.runner import load_batch, load_rules


def docker_stats(container_name: str) -> dict[str, str]:
    out = subprocess.check_output(
        [
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}",
            container_name,
        ],
        text=True,
    ).strip()
    parts = out.split("|") if "|" in out else [container_name, "unknown", "unknown", "unknown"]
    return {
        "container": parts[0],
        "cpu_pct": parts[1],
        "mem_usage": parts[2],
        "mem_pct": parts[3],
    }


def run_opensearch_extra() -> dict[str, Any]:
    batch = load_batch(Path("data/canonical_batch_full.jsonl"))
    eng = OpenSearchEngine(
        index_name="sigtrans_lag_tmp",
        mapping_path=Path("mappings/opensearch_keyword_ci_v1.json"),
    )

    # 1. Ingestion lag: bulk with refresh=false, poll until visible vs refresh=wait_for
    eng.reset_and_ingest([])
    actions = [
        {"_index": eng.index_name, "_id": ev["event_id"], "_source": ev}
        for ev in batch[:1000]
    ]
    t0 = time.perf_counter()
    os_helpers.bulk(eng.client, actions, refresh=False)
    bulk_ack_ms = (time.perf_counter() - t0) * 1000.0
    immediate_cnt = eng.count()
    deadline = time.perf_counter() + 10.0
    while eng.count() < 1000 and time.perf_counter() < deadline:
        time.sleep(0.05)
    visible_lag_ms = (time.perf_counter() - t0) * 1000.0

    # Compare against synchronous refresh=wait_for on full 2,925 events
    t1 = time.perf_counter()
    obs_full = eng.reset_and_ingest(batch)
    sync_full_ingest_ms = (time.perf_counter() - t1) * 1000.0

    stats = docker_stats("sigtrans_opensearch")
    eng.client.indices.delete(index=eng.index_name, ignore=[400, 404])
    return {
        "docker_stats": stats,
        "refresh_false_1000_bulk_ack_ms": round(bulk_ack_ms, 2),
        "refresh_false_immediate_visible_count": immediate_cnt,
        "refresh_false_until_visible_ms": round(visible_lag_ms, 2),
        "refresh_wait_for_2925_events_ms": round(sync_full_ingest_ms, 2),
        "observed_full_count": obs_full,
    }


def run_splunk_extra() -> dict[str, Any]:
    batch = load_batch(Path("data/canonical_batch_full.jsonl"))
    rules_meta = [
        r for r in load_rules(Path("results/e2_corpus_selected.jsonl"), Path("data/raw_corpus/sigma"))
        if r["source"] == "real_sigmahq"
    ][:12]
    sb = SplunkBackend()
    spl_queries: list[str] = []
    for r in rules_meta:
        try:
            spl_queries.append(sb.convert_rule(SigmaRule.from_yaml(r["yaml_text"]))[0])
        except Exception:
            continue
        if len(spl_queries) >= 8:
            break

    spl = SplunkEngine()
    # Warm up Splunk's search dispatcher once on a small slice before scaling timing
    spl.service.indexes[spl.index_name].clean(timeout=60)
    _ = spl.append_events(batch[:50], expected_total=50, wait_seconds=60.0)
    for q in spl_queries:
        _ = spl.run_spl_query(q)

    scaling_rows: list[dict[str, Any]] = []
    for n in (100, 500, 1000, len(batch)):
        sub = batch[:n]
        spl.service.indexes[spl.index_name].clean(timeout=60)
        t0 = time.perf_counter()
        obs = spl.append_events(sub, expected_total=n, wait_seconds=90.0)
        ingest_lag_s = time.perf_counter() - t0

        cold_lats: list[float] = []
        warm_lats: list[float] = []
        for q in spl_queries:
            cold_lats.append(spl.run_spl_query(q).latency_ms)
        # Discard 3 warmup passes before measuring N=10 warm passes per query
        for _ in range(3):
            for q in spl_queries:
                _ = spl.run_spl_query(q)
        for q in spl_queries:
            for _ in range(10):
                warm_lats.append(spl.run_spl_query(q).latency_ms)
        w_sorted = sorted(warm_lats)
        scaling_rows.append(
            {
                "event_count": n,
                "observed_count": obs,
                "ingest_lag_seconds": round(ingest_lag_s, 3),
                "cold_median_ms": round(statistics.median(cold_lats), 2),
                "warm_median_ms": round(statistics.median(warm_lats), 2),
                "warm_iqr_ms": round(percentile(w_sorted, 75) - percentile(w_sorted, 25), 2),
                "warm_median_ci95_ms": bootstrap_ci_median(warm_lats),
                "warm_p95_ms": round(percentile(w_sorted, 95), 2),
            }
        )

    stats = docker_stats("sigtrans_splunk")
    return {
        "docker_stats": stats,
        "n_queries": len(spl_queries),
        "splunk_volume_scaling_and_lag": scaling_rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", required=True, choices=["opensearch", "splunk"])
    args = parser.parse_args()

    out_p = Path("results/e12_container_and_splunk_benchmarks.json")
    existing = json.loads(out_p.read_text()) if out_p.exists() else {}
    if args.stage == "opensearch":
        existing["opensearch"] = run_opensearch_extra()
    else:
        existing["splunk"] = run_splunk_extra()
    out_p.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    print(json.dumps(existing, indent=2))


if __name__ == "__main__":
    main()
