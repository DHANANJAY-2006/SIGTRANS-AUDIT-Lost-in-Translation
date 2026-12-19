"""Part A #7: Cross-Backend (Elasticsearch vs OpenSearch) & Secondary SQL Engine (DuckDB 2.0.1 vs SQLite 3.54.1)."""

from __future__ import annotations

import collections
import importlib.metadata
import json
import re
from pathlib import Path
from typing import Any

import duckdb
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.rule import SigmaRule

from sigtrans.runner import load_batch, load_rules


def run_elasticsearch_vs_opensearch(sigma_root: Path, results_dir: Path) -> dict[str, Any]:
    os_b = OpensearchLuceneBackend()
    es_b = LuceneBackend()

    all_paths = sorted(p for p in (sigma_root / "rules").rglob("*.yml"))
    total = len(all_paths)
    os_ok = 0
    es_ok = 0
    both_ok = 0
    identical_dsl = 0
    different_dsl_samples: list[dict[str, Any]] = []
    es_unsupp = 0

    for p in all_paths:
        rel = str(p.relative_to(sigma_root))
        try:
            sr = SigmaRule.from_yaml(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        q_os = None
        q_es = None
        try:
            q_os = os_b.convert_rule(sr, output_format="dsl_lucene")[0]
            os_ok += 1
        except Exception:
            pass
        try:
            q_es = es_b.convert_rule(sr, output_format="dsl_lucene")[0]
            es_ok += 1
        except SigmaFeatureNotSupportedByBackendError:
            es_unsupp += 1
        except Exception:
            pass

        if q_os is not None and q_es is not None:
            both_ok += 1
            if q_os == q_es:
                identical_dsl += 1
            elif len(different_dsl_samples) < 10:
                different_dsl_samples.append({"rule_key": rel, "os_dsl": q_os, "es_dsl": q_es})

    # Verify DISC-02 & DISC-03 directly on ElasticsearchLuceneBackend
    disc02_rule = SigmaRule.from_yaml(
        "title: disc02\nlogsource:\n  category: test\ndetection:\n  sel:\n    CommandLine|re: 'foo\\s+bar'\n  condition: sel\n"
    )
    disc03_rule = SigmaRule.from_yaml(
        "title: disc03\nlogsource:\n  category: test\ndetection:\n  sel:\n    DestinationIp|cidr: '172.16.0.0/12'\n  condition: sel\n"
    )
    es_disc02_q = es_b.convert_rule(disc02_rule)[0]
    es_disc03_q = es_b.convert_rule(disc03_rule)[0]

    out = {
        "versions": {
            "pysigma": importlib.metadata.version("pysigma"),
            "pysigma-backend-opensearch": importlib.metadata.version("pysigma-backend-opensearch"),
            "pysigma-backend-elasticsearch": importlib.metadata.version("pysigma-backend-elasticsearch"),
        },
        "total_rules": total,
        "opensearch_compiled_ok": os_ok,
        "elasticsearch_compiled_ok": es_ok,
        "elasticsearch_unsupported": es_unsupp,
        "both_compiled_ok": both_ok,
        "byte_identical_dsl_count": identical_dsl,
        "byte_identical_dsl_pct": round(100.0 * identical_dsl / max(1, both_ok), 2),
        "different_dsl_samples": different_dsl_samples,
        "disc02_es_emitted_regex": es_disc02_q,
        "disc03_es_emitted_cidr": es_disc03_q,
        "disc02_and_disc03_identical_bug_in_elasticsearch": ("\\s" in es_disc02_q and "172.16.0.0\\/12" in es_disc03_q),
    }
    (results_dir / "e1_elasticsearch_vs_opensearch.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def _adapt_sqlite_sql_for_duckdb(sql_q: str) -> str:
    """Extract WHERE clause from pySigma sqliteBackend query and adapt SQLite-only syntax to DuckDB."""
    m = re.match(r"^SELECT \* FROM logs WHERE\s+(.*)$", sql_q, flags=re.DOTALL | re.IGNORECASE)
    where = m.group(1) if m else sql_q
    # Adapt `col REGEXP '...'` to DuckDB `regexp_matches(CAST(col AS VARCHAR), '...')`
    where = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s+REGEXP\s+('(?:''|[^'])*')",
        r"regexp_matches(CAST(\1 AS VARCHAR), \2)",
        where,
    )
    return f"SELECT event_id FROM logs WHERE {where}"


def run_duckdb_vs_sqlite(results_dir: Path, batch_path: Path) -> dict[str, Any]:
    """Compare DuckDB 2.0.1 vs ReferenceOracle and SQLite 3.54.1 over exhaustive 2,925-event batch."""
    schema = json.loads(Path("schema/canonical_schema_v1.json").read_text())["fields"]
    batch = load_batch(batch_path)
    rules = [
        r for r in load_rules(results_dir / "e2_corpus_full.jsonl", Path("data/raw_corpus/sigma"))
        if r["source"] == "real_sigmahq"
    ]
    oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_oracle_full.jsonl").read_text().splitlines() if l.strip())
    }
    sqlite_res = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_sqlite_full.jsonl").read_text().splitlines() if l.strip())
    }

    # Build DuckDB table matching sqlite_schema_v1 columns
    col_defs = []
    cols = []
    for fname, spec in schema.items():
        if spec["type"] == "object":
            continue
        cols.append(fname)
        t = spec["type"]
        if t == "integer":
            dt = "BIGINT"
        elif t == "boolean":
            # Keep BOOLEAN native in DuckDB to test strict bool vs SQLite 1/0 integer storage!
            dt = "INTEGER"
        else:
            dt = "VARCHAR"
        col_defs.append(f'"{fname}" {dt}')

    con = duckdb.connect(":memory:")
    con.execute(f"CREATE TABLE logs ({', '.join(col_defs)})")
    placeholders = ", ".join("?" for _ in cols)
    rows = []
    for ev in batch:
        row = []
        for c in cols:
            v = ev.get(c)
            if isinstance(v, bool):
                v = 1 if v else 0
            elif isinstance(v, list):
                v = json.dumps(v, ensure_ascii=False)
            row.append(v)
        rows.append(row)
    con.executemany(f"INSERT INTO logs VALUES ({placeholders})", rows)
    duck_count = con.execute("SELECT COUNT(*) FROM logs").fetchone()[0]

    sq_b = sqliteBackend()
    activated = 0
    divergent_vs_oracle = 0
    fn_rules = 0
    fp_rules = 0
    exec_errors: collections.Counter[str] = collections.Counter()
    like_case_diff_vs_sqlite = 0
    divergent_samples: list[dict[str, Any]] = []

    for r in rules:
        rkey = r["rule_key"]
        o_rec = oracle.get(rkey)
        s_rec = sqlite_res.get(rkey)
        if not o_rec or not s_rec or s_rec.get("compile_status") != "OK":
            continue
        o_ids = set(o_rec["matched_ids"])
        s_ids = set(s_rec["matched_ids"])
        if o_ids:
            activated += 1
        q_duck = _adapt_sqlite_sql_for_duckdb(s_rec["compiled_query"])
        try:
            d_ids = {str(x[0]) for x in con.execute(q_duck).fetchall()}
        except Exception as exc:
            msg = str(exc).splitlines()[0][:120]
            exec_errors[msg] += 1
            continue

        if d_ids != o_ids:
            divergent_vs_oracle += 1
            if o_ids - d_ids:
                fn_rules += 1
            if d_ids - o_ids:
                fp_rules += 1
            if d_ids != s_ids:
                like_case_diff_vs_sqlite += 1
                if len(divergent_samples) < 8:
                    divergent_samples.append(
                        {
                            "rule_key": rkey,
                            "oracle_count": len(o_ids),
                            "sqlite_count": len(s_ids),
                            "duckdb_count": len(d_ids),
                            "query": q_duck[:220],
                        }
                    )

    con.close()
    out = {
        "duckdb_version": duckdb.__version__,
        "ingest_parity": {"expected": len(batch), "observed": duck_count, "parity_ok": duck_count == len(batch)},
        "real_rules_activated_in_oracle": activated,
        "divergent_vs_oracle": divergent_vs_oracle,
        "rules_with_fn": fn_rules,
        "rules_with_fp": fp_rules,
        "duckdb_vs_sqlite_diff_count": like_case_diff_vs_sqlite,
        "exec_errors_count": sum(exec_errors.values()),
        "exec_errors_top": dict(exec_errors.most_common(6)),
        "duckdb_vs_sqlite_diff_samples": divergent_samples,
    }
    (results_dir / "e7_duckdb_vs_sqlite_diff.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    rdir = Path("results")
    es_out = run_elasticsearch_vs_opensearch(Path("data/raw_corpus/sigma"), rdir)
    print("=== Elasticsearch vs OpenSearch ===")
    print(json.dumps(es_out, indent=2))
    duck_out = run_duckdb_vs_sqlite(rdir, Path("data/canonical_batch_full.jsonl"))
    print("=== DuckDB vs SQLite ===")
    print(json.dumps(duck_out, indent=2))
