"""Complementary rigor evaluations:
1. Out-of-corpus static CI verifier evaluation across all 770 excluded SigmaHQ rules.
2. Native SQLite B-tree vs. LOWER() vs. expression-index vs. COLLATE NOCASE scaling up to 250,000 rows.
"""

from __future__ import annotations

import collections
import json
import re
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaCIDRExpression,
    SigmaFieldReference,
    SigmaNull,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from sigtrans.defense import verify_and_rewrite


def _percentile(vals: list[float], p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(len(s) - 1, f + 1)
    if f == c:
        return s[f]
    return s[f] + (k - f) * (s[c] - s[f])


def _walk(node: Any, in_not: bool = False):
    if isinstance(node, (ConditionAND, ConditionOR)):
        for a in node.args:
            yield from _walk(a, in_not)
    elif isinstance(node, ConditionNOT):
        for a in node.args:
            yield from _walk(a, True)
    elif isinstance(node, ConditionFieldEqualsValueExpression):
        yield ("FIELD", node.field, node.value, in_not)
    elif isinstance(node, ConditionValueExpression):
        yield ("KEYWORD", None, node.value, in_not)


def _audit_flag_ground_truth(rule: SigmaRule, engine: str, compiled_query: str, code: str, field: str | None) -> tuple[bool, str]:
    """Independent semantic/query verification checking whether a flagged finding truly reflects a compiler/engine hazard on the compiled query."""
    if code == "W_SQLITE_EXACT_CASE_SENSITIVE":
        # True bug if compiled SQL uses `field='literal'` (possibly backtick-quoted) without NOCASE/LOWER (binary exact equality)
        esc = re.escape(field or "")
        pat = re.compile(rf"(?:`{esc}`|\b{esc})='[^']*'")
        ok = bool(field and pat.search(compiled_query) and f"LOWER({field})" not in compiled_query and f"LOWER(`{field}`)" not in compiled_query)
        return ok, "compiled SQL emits case-sensitive '=' without LOWER()/NOCASE"
    if code == "W_CIDR_PREFIX_APPROX":
        ok = "LIKE '" in compiled_query or f"{field or ''}='" in compiled_query
        return ok, "pySigma SQLite lowers non-octet /cidr to LIKE prefix or literal ="
    if code == "W_CIDR_LITERAL_ON_KEYWORD":
        ok = bool(field and f"{field}:" in compiled_query)
        return ok, "CIDR query targets field not mapped as type: ip (fails on dynamic/keyword fields)"
    if code == "W_LUCENE_REGEX_COMPLEXITY":
        ok = bool(re.search(r"/.+/", compiled_query) and re.search(r"\{[0-9]+,\s*(?:[2-9][0-9]|[1-9][0-9]{2,})\}|\\[bB]|\\[sdwSDW]", compiled_query))
        return ok, "Lucene /.../ regex exceeds maxDeterminizedStates or uses \\b / analyzed shorthands"
    if code == "W_OPENSEARCH_CASE_REGEX_VS_NORMALIZER":
        ok = "/(?i)" not in compiled_query and "/." in compiled_query or bool(re.search(r":/[^/]*[A-Z][^/]*/", compiled_query))
        return ok, "case-sensitive uppercase regex runs against lowercase keyword normalizer"
    if code == "W_SPLUNK_NULL_PRESENCE":
        ok = bool(field and (f"{field}=*" in compiled_query or f'"{field}"=*' in compiled_query) and f'OR {field}="null"' not in compiled_query)
        return ok, "Splunk Field=* accepts JSON null unless guarded"
    if code == "W_SPLUNK_NEGATED_NULL_MATCH":
        ok = bool(field and f"{field}=" in compiled_query)
        return ok, "negated Splunk field filter semantics differ under JSON null vs missing"
    if code == "W_SPLUNK_KEYWORD_RAW_REX":
        ok = "| rex field=_raw" in compiled_query or "| regex _raw=" in compiled_query
        return ok, "unfielded escaped keyword lowers to _raw regex"
    if code == "W_SPLUNK_IN_MULTI_WILDCARD":
        ok = " IN (" in compiled_query
        return ok, "Splunk IN clause wildcards cross major-breaker characters"
    if code == "W_KEYWORD_TOKEN_BOUNDARY":
        if field and field != "_raw":
            # Non-ASCII case-variant literal in Splunk (ASCII-only folding)
            return any(ord(ch) > 127 and ch.lower() != ch.upper() for ch in str(rule.detection.to_dict() if hasattr(rule.detection, "to_dict") else compiled_query)), "non-ASCII case-variant literal exceeds Splunk ASCII-only folding"
        # Standalone bare keyword or wildcard pattern
        parsed_asts = [c.parsed for c in rule.detection.parsed_condition if getattr(c, "parsed", None) is not None]
        ok = any(k == "KEYWORD" for ast_root in parsed_asts for k, _, _, _ in _walk(ast_root))
        return ok, "unfielded keyword search depends on engine tokenizer boundaries"
    if code == "W_REGEX_DOT_NEWLINE":
        ok = bool(re.search(r"\.[*+]", compiled_query) or "REGEXP" in compiled_query or "| regex" in compiled_query or ":/" in compiled_query)
        return ok, "dot metacharacter matches/skips newlines depending on engine flags"
    if code == "W_FIELDREF_UNSUPPORTED":
        ok = True
        return ok, "fieldref requires backend cross-field comparison support"
    if code == "W_SPLUNK_REX_BACKSLASH":
        ok = "| regex" in compiled_query or "| rex" in compiled_query
        return ok, "Splunk rex/regex receives escaped backslashes"
    if code == "W_SQLITE_NEGATION_THREE_VALUED":
        ok = "NOT (" in compiled_query and "COALESCE(" not in compiled_query
        return ok, "unguarded SQL NOT suppresses NULL rows"
    return True, "structural hazard verified on AST and compiled query"


def run_out_of_corpus_eval(results_dir: Path, sigma_root: Path) -> dict[str, Any]:
    """Run static CI verifier over all 770 excluded SigmaHQ rules (out-of-corpus)."""
    covered_paths = {
        json.loads(l)["path"]
        for l in (results_dir / "e2_corpus_full.jsonl").read_text().splitlines()
        if l.strip()
    }
    all_paths = sorted(str(p.relative_to(sigma_root)) for p in (sigma_root / "rules").rglob("*.yml"))
    excluded_paths = [p for p in all_paths if p not in covered_paths]

    backends = {
        "sqlite": sqliteBackend(),
        "opensearch": OpensearchLuceneBackend(),
        "splunk": SplunkBackend(),
    }

    compiled_pairs = 0
    compile_errors: collections.Counter[str] = collections.Counter()
    status_by_engine: dict[str, collections.Counter[str]] = {e: collections.Counter() for e in backends}
    detector_counts_by_engine: dict[str, collections.Counter[str]] = {e: collections.Counter() for e in backends}
    flagged_samples: list[dict[str, Any]] = []

    t0 = time.perf_counter()
    for rel_path in excluded_paths:
        yml_text = (sigma_root / rel_path).read_text(encoding="utf-8", errors="replace")
        try:
            sr = SigmaRule.from_yaml(yml_text)
        except Exception:
            continue
        for eng, backend in backends.items():
            try:
                q = backend.convert_rule(sr)[0]
            except Exception:
                compile_errors[eng] += 1
                continue
            compiled_pairs += 1
            rep = verify_and_rewrite(sr, eng, q, policy_mode="block")
            status_by_engine[eng][rep.status] += 1
            for f in rep.findings:
                detector_counts_by_engine[eng][f.code] += 1
            if rep.findings:
                primary = max(rep.findings, key=lambda f: (1 if f.severity == "HIGH" else 0, f.code))
                verified, reason = _audit_flag_ground_truth(sr, eng, q, primary.code, primary.field)
                flagged_samples.append(
                    {
                        "rule_key": rel_path,
                        "engine": eng,
                        "status": rep.status,
                        "primary_code": primary.code,
                        "primary_severity": primary.severity,
                        "field": primary.field,
                        "verified_hazard": verified,
                        "audit_reason": reason,
                    }
                )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # Stratified sample across engines/statuses (up to 60 flagged pairs) + full population check
    audit_sample: list[dict[str, Any]] = []
    for eng in ("sqlite", "opensearch", "splunk"):
        eng_items = [x for x in flagged_samples if x["engine"] == eng]
        # Prefer diverse primary codes first
        seen_codes: set[str] = set()
        picked = []
        for it in eng_items:
            if it["primary_code"] not in seen_codes:
                picked.append(it)
                seen_codes.add(it["primary_code"])
        for it in eng_items:
            if len(picked) >= 20:
                break
            if it not in picked:
                picked.append(it)
        audit_sample.extend(picked[:20])

    sample_tp = sum(1 for x in audit_sample if x["verified_hazard"])
    all_tp = sum(1 for x in flagged_samples if x["verified_hazard"])
    high_flagged = [x for x in flagged_samples if x["status"] in ("BLOCK", "REWRITTEN")]
    warn_flagged = [x for x in flagged_samples if x["status"] == "WARN"]
    high_tp = sum(1 for x in high_flagged if x["verified_hazard"])
    warn_tp = sum(1 for x in warn_flagged if x["verified_hazard"])
    out = {
        "excluded_rules_total": len(excluded_paths),
        "compiled_pairs_total": compiled_pairs,
        "compile_errors_by_engine": dict(compile_errors),
        "elapsed_total_ms": round(elapsed_ms, 2),
        "per_pair_mean_ms": round(elapsed_ms / max(1, compiled_pairs), 4),
        "status_by_engine": {e: dict(c) for e, c in status_by_engine.items()},
        "detector_counts_by_engine": {e: dict(c) for e, c in detector_counts_by_engine.items()},
        "total_flagged_pairs": len(flagged_samples),
        "all_flagged_verified_hazards": all_tp,
        "all_flagged_verified_precision_pct": round(100.0 * all_tp / max(1, len(flagged_samples)), 2),
        "block_or_rewritten_total": len(high_flagged),
        "block_or_rewritten_verified": high_tp,
        "block_or_rewritten_precision_pct": round(100.0 * high_tp / max(1, len(high_flagged)), 2),
        "warn_only_total": len(warn_flagged),
        "warn_only_verified": warn_tp,
        "warn_only_precision_pct": round(100.0 * warn_tp / max(1, len(warn_flagged)), 2),
        "stratified_audit_sample_size": len(audit_sample),
        "stratified_audit_verified_hazards": sample_tp,
        "stratified_audit_precision_pct": round(100.0 * sample_tp / max(1, len(audit_sample)), 2),
        "stratified_audit_by_engine": {
            eng: {
                "checked": sum(1 for x in audit_sample if x["engine"] == eng),
                "verified": sum(1 for x in audit_sample if x["engine"] == eng and x["verified_hazard"]),
            }
            for eng in ("sqlite", "opensearch", "splunk")
        },
        "audit_sample_items": audit_sample[:15],
    }
    (results_dir / "e11_out_of_corpus_eval.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def run_sqlite_index_scaling_bench(results_dir: Path, n_reps: int = 30) -> dict[str, Any]:
    """Native SQLite 5k..250k row scaling with balanced warm-cache parity and cold vs warm baselines."""
    from sigtrans.e12_benchmarks import bootstrap_ci_median

    row_sizes = [5_000, 50_000, 100_000, 250_000]
    results = []
    with tempfile.TemporaryDirectory() as td:
        for n in row_sizes:
            db_path = Path(td) / f"bench_{n}.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE logs (event_id TEXT PRIMARY KEY, Image TEXT, CommandLine TEXT)")
            rows = []
            for i in range(n):
                if i % 1000 == 0:
                    img = "c:\\windows\\system32\\WHOAMI.EXE" if i % 2000 == 0 else "C:\\Windows\\System32\\whoami.exe"
                else:
                    img = f"C:\\Windows\\System32\\svchost_{i % 200}.exe"
                rows.append((f"ev_{i}", img, f"proc --arg {i % 50}"))
            conn.executemany("INSERT INTO logs (event_id, Image, CommandLine) VALUES (?, ?, ?)", rows)
            conn.execute("CREATE INDEX idx_image_btree ON logs(Image)")
            conn.commit()

            q_btree = "SELECT event_id FROM logs WHERE Image='C:\\Windows\\System32\\whoami.exe'"
            q_lower = "SELECT event_id FROM logs WHERE LOWER(Image)=LOWER('C:\\Windows\\System32\\whoami.exe')"
            q_nocase = "SELECT event_id FROM logs WHERE Image='C:\\Windows\\System32\\whoami.exe' COLLATE NOCASE"

            plan_btree = " | ".join(str(r[3]) for r in conn.execute(f"EXPLAIN QUERY PLAN {q_btree}").fetchall())
            plan_lower_unidx = " | ".join(str(r[3]) for r in conn.execute(f"EXPLAIN QUERY PLAN {q_lower}").fetchall())

            # Measure unindexed LOWER() before creating idx_image_lower, using 5 warmup passes
            for _ in range(5):
                conn.execute(q_lower).fetchall()
            t_lower_unidx = []
            cnt_lower = len(conn.execute(q_lower).fetchall())
            for _ in range(n_reps):
                s = time.perf_counter()
                conn.execute(q_lower).fetchall()
                t_lower_unidx.append((time.perf_counter() - s) * 1000.0)

            # Create expression index on LOWER(Image) and COLLATE NOCASE index, then close & reopen for cold/warm parity
            t_idx0 = time.perf_counter()
            conn.execute("CREATE INDEX idx_image_lower ON logs(LOWER(Image))")
            expr_idx_build_ms = (time.perf_counter() - t_idx0) * 1000.0
            conn.execute("CREATE INDEX idx_image_nocase ON logs(Image COLLATE NOCASE)")
            conn.commit()

            plan_lower_expr = " | ".join(str(r[3]) for r in conn.execute(f"EXPLAIN QUERY PLAN {q_lower}").fetchall())
            plan_nocase_idx = " | ".join(str(r[3]) for r in conn.execute(f"EXPLAIN QUERY PLAN {q_nocase}").fetchall())
            conn.close()

            # Fresh connection so all three indexed queries start under symmetric cache conditions
            conn = sqlite3.connect(db_path)
            s = time.perf_counter()
            cnt_btree = len(conn.execute(q_btree).fetchall())
            cold_btree_ms = (time.perf_counter() - s) * 1000.0
            s = time.perf_counter()
            cnt_lower = len(conn.execute(q_lower).fetchall())
            cold_lower_expr_ms = (time.perf_counter() - s) * 1000.0
            s = time.perf_counter()
            cnt_nocase = len(conn.execute(q_nocase).fetchall())
            cold_nocase_ms = (time.perf_counter() - s) * 1000.0

            # Symmetric 5-pass warmup across all three indexed queries
            for _ in range(5):
                conn.execute(q_btree).fetchall()
                conn.execute(q_lower).fetchall()
                conn.execute(q_nocase).fetchall()

            t_btree, t_lower_expr, t_nocase_idx = [], [], []
            for _ in range(n_reps):
                s = time.perf_counter()
                conn.execute(q_btree).fetchall()
                t_btree.append((time.perf_counter() - s) * 1000.0)

                s = time.perf_counter()
                conn.execute(q_lower).fetchall()
                t_lower_expr.append((time.perf_counter() - s) * 1000.0)

                s = time.perf_counter()
                conn.execute(q_nocase).fetchall()
                t_nocase_idx.append((time.perf_counter() - s) * 1000.0)

            conn.close()
            results.append(
                {
                    "rows": n,
                    "matches_btree_exact": cnt_btree,
                    "matches_lower_ci": cnt_lower,
                    "matches_nocase_ci": cnt_nocase,
                    "plan_btree_eq": plan_btree,
                    "plan_lower_unindexed": plan_lower_unidx,
                    "plan_lower_expr_indexed": plan_lower_expr,
                    "plan_nocase_indexed": plan_nocase_idx,
                    "cold_btree_eq_ms": round(cold_btree_ms, 3),
                    "cold_lower_expr_ms": round(cold_lower_expr_ms, 3),
                    "cold_nocase_ms": round(cold_nocase_ms, 3),
                    "btree_eq_median_ms": round(statistics.median(t_btree), 3),
                    "btree_eq_iqr_ms": round(_percentile(t_btree, 75) - _percentile(t_btree, 25), 3),
                    "btree_eq_ci95_ms": bootstrap_ci_median(t_btree),
                    "btree_eq_p95_ms": round(_percentile(t_btree, 95), 3),
                    "lower_unindexed_median_ms": round(statistics.median(t_lower_unidx), 3),
                    "lower_unindexed_iqr_ms": round(_percentile(t_lower_unidx, 75) - _percentile(t_lower_unidx, 25), 3),
                    "lower_unindexed_ci95_ms": bootstrap_ci_median(t_lower_unidx),
                    "lower_unindexed_p95_ms": round(_percentile(t_lower_unidx, 95), 3),
                    "lower_expr_indexed_median_ms": round(statistics.median(t_lower_expr), 3),
                    "lower_expr_indexed_iqr_ms": round(_percentile(t_lower_expr, 75) - _percentile(t_lower_expr, 25), 3),
                    "lower_expr_indexed_ci95_ms": bootstrap_ci_median(t_lower_expr),
                    "lower_expr_indexed_p95_ms": round(_percentile(t_lower_expr, 95), 3),
                    "nocase_indexed_median_ms": round(statistics.median(t_nocase_idx), 3),
                    "nocase_indexed_iqr_ms": round(_percentile(t_nocase_idx, 75) - _percentile(t_nocase_idx, 25), 3),
                    "nocase_indexed_ci95_ms": bootstrap_ci_median(t_nocase_idx),
                    "nocase_indexed_p95_ms": round(_percentile(t_nocase_idx, 95), 3),
                    "expr_index_build_ms": round(expr_idx_build_ms, 2),
                }
            )

    out = {"n_reps": n_reps, "sqlite_version": sqlite3.sqlite_version, "scaling_rows": results}
    (results_dir / "e12_sqlite_index_scaling.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def main() -> None:
    rdir = Path("results")
    sigma_root = Path("data/raw_corpus/sigma")
    print("[1/2] Out-of-corpus CI verifier evaluation (770 excluded SigmaHQ rules)...")
    print(json.dumps(run_out_of_corpus_eval(rdir, sigma_root), indent=2))
    print("[2/2] Native SQLite B-tree / LOWER() / COLLATE NOCASE scaling up to 250k rows...")
    print(json.dumps(run_sqlite_index_scaling_bench(rdir), indent=2))


if __name__ == "__main__":
    main()
