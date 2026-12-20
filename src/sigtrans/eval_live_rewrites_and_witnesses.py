"""Live OpenSearch & Splunk Witness Minimization, Bounded Rewrite Validation, and E12 Latency."""

from __future__ import annotations

import argparse
import json
import re
import statistics
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.rule import SigmaRule

from sigtrans.e11_eval import percentile
from sigtrans.e12_benchmarks import bootstrap_ci_median
from sigtrans.engines import OpenSearchEngine, SplunkEngine
from sigtrans.minimizer import minimize_witness
from sigtrans.oracle import ReferenceOracle
from sigtrans.runner import load_batch, load_rules


def _rewrite_splunk_null(spl: str) -> str:
    """Bounded rewrite for Splunk null/presence under INDEXED_EXTRACTIONS=json.

    In Splunk JSON ingestion, JSON `null` matches `field=*` and fails `NOT field=*`.
    Replacing `NOT field=*` -> `(NOT field=* OR field="null")`? Wait: in Splunk JSON
    `field=null` is indexed as string "null" OR null value; let's test `isnotnull` /
    explicit `NOT (field=* AND field!="null")` and `field="null"`!
    """
    # Step 1: Remove `NOT NOT field=*` -> `(field=* AND field!="null")`
    out = re.sub(r"\bNOT\s+NOT\s+([A-Za-z0-9_]+)=\*", r'(\1=* AND \1!="null")', spl)
    # Step 2: Rewrite remaining `NOT field=*` (for Sigma `field: null` / `exists: false`)
    # Avoid double-rewriting inside `(field=* AND ...)`
    out = re.sub(r"\bNOT\s+([A-Za-z0-9_]+)=\*", r'(NOT \1=* OR \1="null")', out)
    return out


def _rewrite_splunk_in_wildcards(spl: str) -> str:
    """Expand `Field IN ("*a*b*", ...)` to explicit OR equality predicates."""
    def _repl(m: re.Match[str]) -> str:
        fld = m.group(1)
        items = re.findall(r'"([^"]*)"', m.group(2))
        if not items:
            return m.group(0)
        return "(" + " OR ".join(f'{fld}="{it}"' for it in items) + ")"
    return re.sub(r'\b([A-Za-z0-9_]+)\s+IN\s*\(([^)]+)\)', _repl, spl)


def run_opensearch_stage(
    batch: list[dict[str, Any]],
    rules: dict[str, dict[str, Any]],
    divs: list[dict[str, Any]],
    oracle: ReferenceOracle,
    *,
    suffix: str = "",
    sample_limit: int = 60,
    n_reps: int = 10,
) -> dict[str, Any]:
    os_ci = OpenSearchEngine(index_name="sigtrans_ci_v1", mapping_path=Path("mappings/opensearch_keyword_ci_v1.json"))
    os_ci.reset_and_ingest(batch)
    batch_by_id = {e["event_id"]: e for e in batch}

    # 1. Minimize OpenSearch CI witnesses (all real + probe with event witnesses)
    os_divs = [d for d in divs if d["engine"] == "opensearch_ci"]
    witnesses = []
    for d in os_divs:
        err_ids = d.get("fn_ids") or d.get("fp_ids") or []
        if not err_ids:
            continue
        rkey = d["rule_key"]
        eid = err_ids[0]
        ev = batch_by_id[eid]
        dsl = d["compiled_query"]

        def _eval_os(cand_ev: dict[str, Any]) -> bool:
            os_ci.reset_and_ingest([cand_ev])
            res = os_ci.run_dsl_query(dsl)
            return cand_ev["event_id"] in res.matched_ids

        w = minimize_witness(
            rules[rkey]["yaml_text"],
            ev,
            oracle,
            _eval_os,
            engine_name="opensearch_ci",
            engine_version=os_ci.version,
            compiled_query=json.dumps(dsl),
        )
        if w:
            w["source"] = d["source"]
            w["secondary_class"] = d["secondary_class"]
            w["primary_root_cause"] = d["primary_root_cause"]
            witnesses.append(w)

    Path(f"results/minimized_witnesses_opensearch{suffix}.jsonl").write_text(
        "\n".join(json.dumps(w, ensure_ascii=False) for w in witnesses) + "\n", encoding="utf-8"
    )

    # 2. Test bounded `.keyword` rewrite on OpenSearch default dynamic mapping (E5/E11)
    os_def = OpenSearchEngine(index_name="sigtrans_default_v1", mapping_path=Path("mappings/opensearch_default_v1.json"))
    os_def.reset_and_ingest(batch)
    raw_oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in Path(f"results/raw_oracle{suffix}.jsonl").read_text().splitlines() if l.strip())
    }
    os_def_divs = [d for d in divs if d["engine"] == "opensearch_default" and d["source"] == "real_sigmahq"]
    backend = OpensearchLuceneBackend()
    def_fixed = 0
    def_tested = 0
    orig_lats: list[float] = []
    rew_lats: list[float] = []

    text_analyzed_fields = ["CommandLine", "ParentCommandLine", "ScriptBlockText", "Description", "c_uri"]
    for d in os_def_divs[:sample_limit]:
        rkey = d["rule_key"]
        dsl_orig = d["compiled_query"]
        q_str = dsl_orig["query"]["bool"]["must"][0]["query_string"]["query"]
        q_rew = q_str
        # Rewrite un-suffixed string fields to .keyword (also for all string fields dynamically mapped as text+keyword)
        for fld in [
            "Image", "ParentImage", "OriginalFileName", "TargetObject", "TargetFilename",
            "Details", "ImageLoaded", "SourceImage", "TargetImage", "ImagePath", "User",
            "IntegrityLevel", "Provider_Name", "DestinationIp", "SourceIp", "QueryName",
            "Hashes", "PipeName", "Product", "ServiceFileName", "Company", "CurrentDirectory",
            "ParentUser", "GrantedAccess", "CallTrace", "DestinationHostname", "ServiceName",
            "Signed", "a0", "a1", "type", *text_analyzed_fields,
        ]:
            q_rew = re.sub(rf"\b{fld}:", f"{fld}.keyword:", q_rew)
        if q_rew == q_str:
            continue
        def_tested += 1
        dsl_rew = {"query": {"bool": {"must": [{"query_string": {"query": q_rew, "analyze_wildcard": True}}]}}}
        _ = os_def.run_dsl_query(dsl_orig)
        _ = os_def.run_dsl_query(dsl_rew)
        for _ in range(n_reps):
            orig_lats.append(os_def.run_dsl_query(dsl_orig).latency_ms)
            rew_lats.append(os_def.run_dsl_query(dsl_rew).latency_ms)
        res_new = os_def.run_dsl_query(dsl_rew)
        o_ids = set(raw_oracle[rkey]["matched_ids"])
        # Note: dynamic .keyword without lowercase_norm still differs on swapped-case variants,
        # so measure exact FN reduction vs raw un-normalized keyword
        old_fn = d["fn_count"]
        new_fn = len(o_ids - set(res_new.matched_ids))
        if new_fn < old_fn:
            def_fixed += 1

    # 3. Test IP-mapped index rewrite for the 3 real OpenSearch CIDR rules
    ip_mapping = json.loads(Path("mappings/opensearch_keyword_ci_v1.json").read_text())
    ip_mapping["settings"]["index.mapping.ignore_malformed"] = True
    ip_mapping["mappings"]["properties"]["DestinationIp"] = {"type": "ip"}
    ip_mapping["mappings"]["properties"]["SourceIp"] = {"type": "ip"}
    os_ip = OpenSearchEngine(index_name="sigtrans_ip_v1")
    os_ip.mapping = ip_mapping
    os_ip.reset_and_ingest(batch)
    cidr_fixed = 0
    cidr_total = 0
    for d in os_divs:
        if d["secondary_class"] != "cidr_ip" or d["source"] != "real_sigmahq":
            continue
        cidr_total += 1
        rkey = d["rule_key"]
        dsl_orig = d["compiled_query"]
        q_str = dsl_orig["query"]["bool"]["must"][0]["query_string"]["query"]
        # Replace escaped CIDR literals `Field:a.b.c.d\/p` with Lucene IP range `Field:[lo TO hi]`
        import ipaddress
        def _cidr_repl(m: re.Match[str]) -> str:
            fld, ip_s, pfx = m.group(1), m.group(2), m.group(3)
            net = ipaddress.ip_network(f"{ip_s}/{pfx}", strict=False)
            return f"{fld}:[{net.network_address} TO {net.broadcast_address}]"
        q_ip = re.sub(r"\b(DestinationIp|SourceIp):([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\\/([0-9]+)", _cidr_repl, q_str)
        dsl_ip = {"query": {"bool": {"must": [{"query_string": {"query": q_ip, "analyze_wildcard": True}}]}}}
        res_ip = os_ip.run_dsl_query(dsl_ip)
        o_ids = set(raw_oracle[rkey]["matched_ids"])
        if set(res_ip.matched_ids) == o_ids:
            cidr_fixed += 1

    return {
        "opensearch_witnesses_minimized": len(witnesses),
        "default_dynamic_dot_keyword_sample_tested": def_tested,
        "default_dynamic_dot_keyword_fn_reduced": def_fixed,
        "cidr_ip_rewrite_tested": cidr_total,
        "cidr_ip_rewrite_exact_fixed": cidr_fixed,
        "n_reps": n_reps,
        "orig_median_ms": round(statistics.median(orig_lats), 3) if orig_lats else 0.0,
        "orig_median_ci95_ms": bootstrap_ci_median(orig_lats),
        "orig_p95_ms": round(percentile(sorted(orig_lats), 95), 3) if orig_lats else 0.0,
        "rew_median_ms": round(statistics.median(rew_lats), 3) if rew_lats else 0.0,
        "rew_median_ci95_ms": bootstrap_ci_median(rew_lats),
        "rew_p95_ms": round(percentile(sorted(rew_lats), 95), 3) if rew_lats else 0.0,
    }


def run_splunk_stage(
    batch: list[dict[str, Any]],
    rules: dict[str, dict[str, Any]],
    divs: list[dict[str, Any]],
    oracle: ReferenceOracle,
    *,
    suffix: str = "",
    n_reps: int = 10,
) -> dict[str, Any]:
    spl = SplunkEngine()
    spl.reset_and_ingest(batch)
    batch_by_id = {e["event_id"]: e for e in batch}
    raw_oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in Path(f"results/raw_oracle{suffix}.jsonl").read_text().splitlines() if l.strip())
    }
    spl_divs = [d for d in divs if d["engine"] == "splunk"]

    rewritten_tested = 0
    rewritten_fixed = 0
    rewritten_exact_zero = 0
    per_rule_outcomes: list[dict[str, Any]] = []
    orig_lats: list[float] = []
    rew_lats: list[float] = []

    from sigtrans.defense import verify_and_rewrite

    for d in spl_divs:
        if d["source"] != "real_sigmahq":
            continue
        rkey = d["rule_key"]
        full_q = d["compiled_query"]
        sr = SigmaRule.from_yaml(rules[rkey]["yaml_text"])
        rep = verify_and_rewrite(sr, "splunk", full_q, policy_mode="block")
        rws = [rw for rw in rep.rewrites if rw.action == "REWRITTEN" and rw.rewritten_query]
        if not rws:
            continue
        rew_full = rws[-1].rewritten_query
        assert rew_full is not None
        m_orig = re.match(r'^search index=sigtrans sourcetype="sigtrans:canonical"\s+(.*?)\s*\|\s*table event_id$', full_q, flags=re.DOTALL)
        m_rew = re.match(r'^search index=sigtrans sourcetype="sigtrans:canonical"\s+(.*?)\s*\|\s*table event_id$', rew_full, flags=re.DOTALL)
        if not m_orig or not m_rew:
            continue
        inner = m_orig.group(1)
        rew_inner = m_rew.group(1)
        if rew_inner == inner:
            continue
        rewritten_tested += 1
        _ = spl.run_spl_query(inner)
        _ = spl.run_spl_query(rew_inner)
        for _ in range(n_reps):
            orig_lats.append(spl.run_spl_query(inner).latency_ms)
            rew_lats.append(spl.run_spl_query(rew_inner).latency_ms)
        res_new = spl.run_spl_query(rew_inner)
        o_ids = set(raw_oracle[rkey]["matched_ids"])
        old_err = d["fn_count"] + d["fp_count"]
        new_err = len(o_ids ^ set(res_new.matched_ids))
        if new_err < old_err:
            rewritten_fixed += 1
        if new_err == 0:
            rewritten_exact_zero += 1
        per_rule_outcomes.append(
            {
                "rule_key": rkey,
                "old_err": old_err,
                "new_err": new_err,
                "exact_zero": new_err == 0,
            }
        )

    # Minimize representative Splunk witnesses (unique event_id per trial, zero index cleans!)
    witnesses = []
    spl.service.indexes[spl.index_name].clean(timeout=60)
    trial_counter = [0]
    for d in spl_divs:
        err_ids = d.get("fn_ids") or d.get("fp_ids") or []
        if not err_ids:
            continue
        rkey = d["rule_key"]
        eid = err_ids[0]
        ev = batch_by_id[eid]
        full_q = d["compiled_query"]
        m = re.match(r'^search index=sigtrans sourcetype="sigtrans:canonical"\s+(.*?)\s*\|\s*table event_id$', full_q, flags=re.DOTALL)
        if not m:
            continue
        inner = m.group(1)

        def _eval_spl(cand_ev: dict[str, Any]) -> bool:
            trial_counter[0] += 1
            tid = f"min_spl_{trial_counter[0]:04d}"
            ev_copy = dict(cand_ev)
            ev_copy["event_id"] = tid
            spl.append_events([ev_copy], expected_total=trial_counter[0], wait_seconds=15.0)
            res = spl.run_spl_query(inner)
            return tid in res.matched_ids

        w = minimize_witness(
            rules[rkey]["yaml_text"],
            ev,
            oracle,
            _eval_spl,
            engine_name="splunk",
            engine_version=spl.version,
            compiled_query=full_q,
        )
        if w:
            w["source"] = d["source"]
            w["secondary_class"] = d["secondary_class"]
            w["primary_root_cause"] = d["primary_root_cause"]
            witnesses.append(w)

    Path(f"results/minimized_witnesses_splunk{suffix}.jsonl").write_text(
        "\n".join(json.dumps(w, ensure_ascii=False) for w in witnesses) + "\n", encoding="utf-8"
    )

    return {
        "splunk_witnesses_minimized": len(witnesses),
        "splunk_rewritable_real_rules": rewritten_tested,
        "splunk_rewrites_error_reduced": rewritten_fixed,
        "splunk_rewrites_exact_zero": rewritten_exact_zero,
        "splunk_per_rule_outcomes": per_rule_outcomes,
        "n_reps": n_reps,
        "orig_median_ms": round(statistics.median(orig_lats), 2) if orig_lats else 0.0,
        "orig_median_ci95_ms": bootstrap_ci_median(orig_lats),
        "orig_p95_ms": round(percentile(sorted(orig_lats), 95), 2) if orig_lats else 0.0,
        "rew_median_ms": round(statistics.median(rew_lats), 2) if rew_lats else 0.0,
        "rew_median_ci95_ms": bootstrap_ci_median(rew_lats),
        "rew_p95_ms": round(percentile(sorted(rew_lats), 95), 2) if rew_lats else 0.0,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", required=True, choices=["opensearch", "splunk"])
    parser.add_argument("--batch", type=Path, default=Path("data/canonical_batch_v2.jsonl"))
    parser.add_argument("--corpus", type=Path, default=Path("results/e2_corpus_selected.jsonl"))
    parser.add_argument("--suffix", default="")
    parser.add_argument("--n-reps", type=int, default=10)
    args = parser.parse_args()

    batch = load_batch(args.batch)
    rules = {
        r["rule_key"]: r
        for r in load_rules(args.corpus, Path("data/raw_corpus/sigma"))
    }
    divs = [
        json.loads(l)
        for l in Path(f"results/differential_divergences{args.suffix}.jsonl").read_text().splitlines()
        if l.strip()
    ]
    oracle = ReferenceOracle()
    out_p = Path(f"results/e11_live_opensearch_splunk_eval{args.suffix}.json")
    existing = json.loads(out_p.read_text()) if out_p.exists() else {}

    if args.stage == "opensearch":
        existing["opensearch"] = run_opensearch_stage(
            batch, rules, divs, oracle, suffix=args.suffix, n_reps=args.n_reps
        )
    else:
        existing["splunk"] = run_splunk_stage(
            batch, rules, divs, oracle, suffix=args.suffix, n_reps=args.n_reps
        )

    out_p.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    print(json.dumps(existing, indent=2))


if __name__ == "__main__":
    main()
