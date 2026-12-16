"""E12 OpenSearch storage size, volume scaling, and cold/warm query latency benchmarks."""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.rule import SigmaRule

from sigtrans.e11_eval import percentile
from sigtrans.engines import OpenSearchEngine
from sigtrans.runner import load_batch, load_rules


def main() -> None:
    base_batch = load_batch(Path("data/canonical_batch_full.jsonl"))
    rules = [
        r for r in load_rules(Path("results/e2_corpus_selected.jsonl"), Path("data/raw_corpus/sigma"))
        if r["source"] == "real_sigmahq"
    ][:20]
    backend = OpensearchLuceneBackend()
    dsls = []
    for r in rules:
        try:
            dsls.append(backend.convert_rule(SigmaRule.from_yaml(r["yaml_text"]), output_format="dsl_lucene")[0])
        except Exception:
            continue

    # 1. Measure index storage bytes across strict CI, strict raw, and default dynamic on 2,925 events
    storage_stats: dict[str, Any] = {}
    for idx_name, map_path in [
        ("sigtrans_ci_v1", Path("mappings/opensearch_keyword_ci_v1.json")),
        ("sigtrans_strict_v1", Path("mappings/opensearch_strict_v1.json")),
        ("sigtrans_default_v1", Path("mappings/opensearch_default_v1.json")),
    ]:
        eng = OpenSearchEngine(index_name=idx_name, mapping_path=map_path)
        eng.reset_and_ingest(base_batch)
        st = eng.client.indices.stats(index=idx_name, metric="store,docs")
        idx_st = st["indices"][idx_name]["primaries"]
        storage_stats[idx_name] = {
            "docs_count": idx_st["docs"]["count"],
            "store_bytes": idx_st["store"]["size_in_bytes"],
        }
        eng.client.indices.delete(index=idx_name)

    # 2. Measure volume scaling (100, 1000, 2925 events) + cold vs warm cache on sigtrans_scale_tmp
    scaling_rows: list[dict[str, Any]] = []
    for n in (100, 1000, 2925):
        sub = base_batch[:n]
        eng = OpenSearchEngine(
            index_name="sigtrans_scale_tmp",
            mapping_path=Path("mappings/opensearch_keyword_ci_v1.json"),
        )
        eng.reset_and_ingest(sub)
        eng.client.indices.clear_cache(index="sigtrans_scale_tmp")
        cold_lats = [eng.run_dsl_query(d).latency_ms for d in dsls]
        warm_lats = []
        for _ in range(3):
            for d in dsls:
                warm_lats.append(eng.run_dsl_query(d).latency_ms)
        st = eng.client.indices.stats(index="sigtrans_scale_tmp", metric="store")
        store_b = st["indices"]["sigtrans_scale_tmp"]["primaries"]["store"]["size_in_bytes"]
        eng.client.indices.delete(index="sigtrans_scale_tmp")
        scaling_rows.append(
            {
                "event_count": n,
                "store_bytes": store_b,
                "cold_median_ms": round(statistics.median(cold_lats), 3),
                "warm_median_ms": round(statistics.median(warm_lats), 3),
                "warm_p95_ms": round(percentile(sorted(warm_lats), 95), 3),
            }
        )

    out = {"index_storage_2925_events": storage_stats, "opensearch_scaling": scaling_rows}
    Path("results/e12_opensearch_benchmarks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
