"""Sequential Differential Runner for E0, E2, and E4-E7.

Runs one engine at a time to stay within 8 GB RAM limits while enforcing
identical canonical input, schema lock, and exact ingest parity.
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans import SCHEMA_VERSION
from sigtrans.engines import OpenSearchEngine, SQLiteEngine, SplunkEngine
from sigtrans.oracle import ReferenceOracle, _ast_signature, canonical_json_hash
from sigtrans.probes import PROBES


def load_batch(batch_path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in batch_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_rules(corpus_path: Path, sigma_root: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        yml = (sigma_root / rec["path"]).read_text(encoding="utf-8", errors="replace")
        items.append(
            {
                "rule_key": rec["path"],
                "rule_id": rec.get("id"),
                "title": rec.get("title"),
                "source": "real_sigmahq",
                "strata": rec.get("strata", []),
                "features": rec.get("features", {}),
                "yaml_text": yml,
            }
        )
    for p in PROBES:
        items.append(
            {
                "rule_key": p.probe_id,
                "rule_id": p.probe_id,
                "title": p.title,
                "source": "probe",
                "strata": [p.experiment, p.axis],
                "features": {},
                "yaml_text": p.yaml_text,
            }
        )
    return items


def record_parity(parity_path: Path, engine_label: str, expected: int, observed: int, version: str, batch_hash: str) -> None:
    data: dict[str, Any] = {}
    if parity_path.exists():
        data = json.loads(parity_path.read_text(encoding="utf-8"))
    data[engine_label] = {
        "schema_version": SCHEMA_VERSION,
        "engine_version": version,
        "batch_hash": batch_hash,
        "expected_count": expected,
        "observed_count": observed,
        "parity_ok": expected == observed,
    }
    parity_path.parent.mkdir(parents=True, exist_ok=True)
    parity_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    if expected != observed:
        raise RuntimeError(f"Gate 0 parity failure on {engine_label}: expected {expected}, observed {observed}")


_ORACLE_BATCH: list[dict[str, Any]] = []
_ORACLE_EVENT_HASHES: list[str] = []


def _init_oracle_worker(batch: list[dict[str, Any]]) -> None:
    global _ORACLE_BATCH, _ORACLE_EVENT_HASHES
    _ORACLE_BATCH = batch
    _ORACLE_EVENT_HASHES = [canonical_json_hash(ev) for ev in batch]


def _eval_one_oracle(r: dict[str, Any]) -> dict[str, Any]:
    import hashlib

    oracle = ReferenceOracle()
    sigma_rule = SigmaRule.from_yaml(r["yaml_text"])
    r_h = canonical_json_hash(sigma_rule.to_dict())
    ast_h = ""
    if sigma_rule.detection and len(sigma_rule.detection.parsed_condition) == 1 and sigma_rule.detection.parsed_condition[0].parsed is not None:
        ast_h = hashlib.sha256(_ast_signature(sigma_rule.detection.parsed_condition[0].parsed).encode("utf-8")).hexdigest()
    matched: list[str] = []
    reasons_by_ev: dict[str, list[str]] = {}
    status = "OK"
    err = ""
    for ev, ev_h in zip(_ORACLE_BATCH, _ORACLE_EVENT_HASHES):
        res = oracle.evaluate_rule(sigma_rule, ev, rule_hash=r_h, event_hash=ev_h, ast_hash=ast_h)
        if res.status in ("PARSE_ERROR", "UNSUPPORTED", "ERROR"):
            status = res.status
            err = res.detail
            break
        if res.matched:
            matched.append(ev["event_id"])
            reasons_by_ev[ev["event_id"]] = list(res.reason_codes)
        elif set(res.reason_codes) & {"MISSING_FIELD", "NULL_VALUE", "EMPTY_STRING", "EMPTY_ARRAY", "TYPE_MISMATCH", "NEGATION_APPLIED"}:
            if len(reasons_by_ev) < 25:
                reasons_by_ev[ev["event_id"]] = list(res.reason_codes)
    return {
        "engine": "oracle",
        "engine_version": oracle.version,
        "rule_key": r["rule_key"],
        "rule_id": r["rule_id"],
        "title": r["title"],
        "source": r["source"],
        "strata": r["strata"],
        "compile_status": "OK",
        "exec_status": status,
        "matched_ids": sorted(matched),
        "reasons_sample": reasons_by_ev,
        "error": err,
    }


def run_oracle(batch: list[dict[str, Any]], rules: list[dict[str, Any]], out_path: Path, parity_path: Path, batch_hash: str) -> None:
    oracle = ReferenceOracle()
    record_parity(parity_path, f"oracle_{len(batch)}", len(batch), len(batch), oracle.version, batch_hash)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        if len(rules) > 500:
            with ProcessPoolExecutor(max_workers=4, initializer=_init_oracle_worker, initargs=(batch,)) as pool:
                for rec in pool.map(_eval_one_oracle, rules, chunksize=32):
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        else:
            _init_oracle_worker(batch)
            for r in rules:
                f.write(json.dumps(_eval_one_oracle(r), ensure_ascii=False) + "\n")


def run_sqlite(batch: list[dict[str, Any]], rules: list[dict[str, Any]], out_path: Path, parity_path: Path, batch_hash: str) -> None:
    eng = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    observed = eng.reset_and_ingest(batch)
    record_parity(parity_path, "sqlite", len(batch), observed, eng.version, batch_hash)
    backend = sqliteBackend()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in rules:
            sigma_rule = SigmaRule.from_yaml(r["yaml_text"])
            try:
                queries = backend.convert_rule(sigma_rule)
                sql = queries[0]
            except Exception as exc:
                f.write(
                    json.dumps(
                        {
                            "engine": "sqlite",
                            "engine_version": eng.version,
                            "rule_key": r["rule_key"],
                            "source": r["source"],
                            "strata": r["strata"],
                            "compile_status": f"COMPILE_ERR:{type(exc).__name__}",
                            "exec_status": "SKIPPED",
                            "matched_ids": [],
                            "error": str(exc),
                        }
                    )
                    + "\n"
                )
                continue
            res = eng.run_query(sql)
            f.write(
                json.dumps(
                    {
                        "engine": "sqlite",
                        "engine_version": res.engine_version,
                        "rule_key": r["rule_key"],
                        "source": r["source"],
                        "strata": r["strata"],
                        "compile_status": "OK",
                        "compiled_query": sql,
                        "exec_status": res.status,
                        "matched_ids": sorted(res.matched_ids),
                        "latency_ms": round(res.latency_ms, 3),
                        "error": res.error,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    eng.close()


def run_opensearch(
    batch: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    out_path: Path,
    parity_path: Path,
    batch_hash: str,
    *,
    variant: str = "strict",
) -> None:
    if variant == "strict":
        eng = OpenSearchEngine(
            index_name="sigtrans_strict_v1",
            mapping_path=Path("mappings/opensearch_strict_v1.json"),
        )
        label = "opensearch_strict"
    elif variant == "ci":
        eng = OpenSearchEngine(
            index_name="sigtrans_ci_v1",
            mapping_path=Path("mappings/opensearch_keyword_ci_v1.json"),
        )
        label = "opensearch_ci"
    else:
        eng = OpenSearchEngine(
            index_name="sigtrans_default_v1",
            mapping_path=Path("mappings/opensearch_default_v1.json"),
        )
        label = "opensearch_default"

    observed = eng.reset_and_ingest(batch)
    record_parity(parity_path, label, len(batch), observed, eng.version, batch_hash)
    backend = OpensearchLuceneBackend()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in rules:
            sigma_rule = SigmaRule.from_yaml(r["yaml_text"])
            try:
                dsl_list = backend.convert_rule(sigma_rule, output_format="dsl_lucene")
                dsl = dsl_list[0]
            except Exception as exc:
                f.write(
                    json.dumps(
                        {
                            "engine": label,
                            "engine_version": eng.version,
                            "rule_key": r["rule_key"],
                            "source": r["source"],
                            "strata": r["strata"],
                            "compile_status": f"COMPILE_ERR:{type(exc).__name__}",
                            "exec_status": "SKIPPED",
                            "matched_ids": [],
                            "error": str(exc),
                        }
                    )
                    + "\n"
                )
                continue
            res = eng.run_dsl_query(dsl)
            f.write(
                json.dumps(
                    {
                        "engine": label,
                        "engine_version": res.engine_version,
                        "rule_key": r["rule_key"],
                        "source": r["source"],
                        "strata": r["strata"],
                        "compile_status": "OK",
                        "compiled_query": dsl,
                        "exec_status": res.status,
                        "matched_ids": sorted(res.matched_ids),
                        "latency_ms": round(res.latency_ms, 3),
                        "error": res.error,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )


def run_splunk(batch: list[dict[str, Any]], rules: list[dict[str, Any]], out_path: Path, parity_path: Path, batch_hash: str) -> None:
    eng = SplunkEngine()
    observed = eng.reset_and_ingest(batch)
    record_parity(parity_path, "splunk", len(batch), observed, eng.version, batch_hash)
    backend = SplunkBackend()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for i, r in enumerate(rules):
            sigma_rule = SigmaRule.from_yaml(r["yaml_text"])
            try:
                queries = backend.convert_rule(sigma_rule)
                spl = queries[0]
            except Exception as exc:
                f.write(
                    json.dumps(
                        {
                            "engine": "splunk",
                            "engine_version": eng.version,
                            "rule_key": r["rule_key"],
                            "source": r["source"],
                            "strata": r["strata"],
                            "compile_status": f"COMPILE_ERR:{type(exc).__name__}",
                            "exec_status": "SKIPPED",
                            "matched_ids": [],
                            "error": str(exc),
                        }
                    )
                    + "\n"
                )
                continue
            res = eng.run_spl_query(spl)
            f.write(
                json.dumps(
                    {
                        "engine": "splunk",
                        "engine_version": res.engine_version,
                        "rule_key": r["rule_key"],
                        "source": r["source"],
                        "strata": r["strata"],
                        "compile_status": "OK",
                        "compiled_query": res.query,
                        "exec_status": res.status,
                        "matched_ids": sorted(res.matched_ids),
                        "latency_ms": round(res.latency_ms, 3),
                        "error": res.error,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            if (i + 1) % 50 == 0:
                f.flush()
                print(f"[splunk] completed {i + 1}/{len(rules)} rules", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", required=True, choices=["oracle", "sqlite", "opensearch_strict", "opensearch_ci", "opensearch_default", "splunk"])
    parser.add_argument("--corpus", default="results/e2_corpus_selected.jsonl")
    parser.add_argument("--batch", default="data/canonical_batch_v2.jsonl")
    parser.add_argument("--out-suffix", default="")
    args = parser.parse_args()

    batch = load_batch(Path(args.batch))
    batch_hash = canonical_json_hash(batch)
    rules = load_rules(Path(args.corpus), Path("data/raw_corpus/sigma"))
    suf = args.out_suffix
    parity_path = Path(f"results/e0_ingest_parity{suf}.json")

    if args.engine == "oracle":
        run_oracle(batch, rules, Path(f"results/raw_oracle{suf}.jsonl"), parity_path, batch_hash)
    elif args.engine == "sqlite":
        run_sqlite(batch, rules, Path(f"results/raw_sqlite{suf}.jsonl"), parity_path, batch_hash)
    elif args.engine == "opensearch_strict":
        run_opensearch(batch, rules, Path(f"results/raw_opensearch_strict{suf}.jsonl"), parity_path, batch_hash, variant="strict")
    elif args.engine == "opensearch_ci":
        run_opensearch(batch, rules, Path(f"results/raw_opensearch_ci{suf}.jsonl"), parity_path, batch_hash, variant="ci")
    elif args.engine == "opensearch_default":
        run_opensearch(batch, rules, Path(f"results/raw_opensearch_default{suf}.jsonl"), parity_path, batch_hash, variant="default")
    elif args.engine == "splunk":
        run_splunk(batch, rules, Path(f"results/raw_splunk{suf}.jsonl"), parity_path, batch_hash)


if __name__ == "__main__":
    main()
