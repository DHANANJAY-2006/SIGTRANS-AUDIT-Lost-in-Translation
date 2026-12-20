"""Journal-grade E2 impact breakdown, E11 residual failure audit, and per-rule E11 ablation."""

from __future__ import annotations

import collections
import json
import re
from pathlib import Path
from typing import Any

import yaml
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.defense import verify_and_rewrite
from sigtrans.engines import SQLiteEngine
from sigtrans.eval_live_rewrites_and_witnesses import _rewrite_splunk_in_wildcards, _rewrite_splunk_null
from sigtrans.runner import load_batch, load_rules


def compute_metadata_impact(results_dir: Path, sigma_root: Path) -> dict[str, Any]:
    """Compare SigmaHQ corpus metadata (severity, status, category, product, tactics) vs divergent rules."""
    e1_lines = (results_dir / "e1_compile_matrix" / "e1_ast_signatures.jsonl").read_text().splitlines()
    corpus_full = [json.loads(l) for l in (results_dir / "e2_corpus_full.jsonl").read_text().splitlines() if l.strip()]
    covered_paths = {r["path"] for r in corpus_full}

    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip() and l
    ]
    strict_div_paths = {
        d["rule_key"]
        for d in divs
        if d["source"] == "real_sigmahq" and d["engine"] in ("sqlite", "opensearch_ci", "splunk")
    }
    def_div_paths = {
        d["rule_key"]
        for d in divs
        if d["source"] == "real_sigmahq" and d["engine"] == "opensearch_default"
    }

    # Activated set on strict baselines (union of oracle matches across covered rules)
    oracle_full = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_oracle_full.jsonl").read_text().splitlines() if l.strip())
        if r.get("source") == "real_sigmahq"
    }
    activated_paths = {k for k, v in oracle_full.items() if v.get("matched_ids")}

    # Per-engine divergent & activated sets
    eng_raw_maps: dict[str, set[str]] = {}
    for ename in ("sqlite", "opensearch_ci", "splunk"):
        p_eng = results_dir / f"raw_{ename}_full.jsonl"
        if p_eng.exists():
            ok_set = set()
            for l in p_eng.read_text().splitlines():
                if not l.strip():
                    continue
                rec = json.loads(l)
                if rec.get("source") == "real_sigmahq" and rec.get("compile_status") == "OK" and rec.get("exec_status") == "OK":
                    if oracle_full.get(rec["rule_key"], {}).get("matched_ids"):
                        ok_set.add(rec["rule_key"])
            eng_raw_maps[ename] = ok_set
        else:
            eng_raw_maps[ename] = set()

    eng_div_paths = {
        ename: {
            d["rule_key"]
            for d in divs
            if d["source"] == "real_sigmahq" and d["engine"] == ename
        }
        for ename in ("sqlite", "opensearch_ci", "splunk")
    }

    sev_all: collections.Counter[str] = collections.Counter()
    sev_cov: collections.Counter[str] = collections.Counter()
    sev_act: collections.Counter[str] = collections.Counter()
    sev_div: collections.Counter[str] = collections.Counter()
    sev_eng_act: dict[str, collections.Counter[str]] = {e: collections.Counter() for e in ("sqlite", "opensearch_ci", "splunk")}
    sev_eng_div: dict[str, collections.Counter[str]] = {e: collections.Counter() for e in ("sqlite", "opensearch_ci", "splunk")}

    status_all: collections.Counter[str] = collections.Counter()
    status_div: collections.Counter[str] = collections.Counter()

    cat_act: collections.Counter[str] = collections.Counter()
    cat_div: collections.Counter[str] = collections.Counter()
    prod_act: collections.Counter[str] = collections.Counter()
    prod_div: collections.Counter[str] = collections.Counter()
    tactic_act: collections.Counter[str] = collections.Counter()
    tactic_div: collections.Counter[str] = collections.Counter()

    all_paths = sorted(
        str(p.relative_to(sigma_root))
        for p in (sigma_root / "rules").rglob("*.yml")
    )
    for rel_path in all_paths:
        try:
            doc = yaml.safe_load((sigma_root / rel_path).read_text(encoding="utf-8", errors="replace")) or {}
        except Exception:
            doc = {}
        lvl = str(doc.get("level") or "unspecified").lower()
        st = str(doc.get("status") or "unspecified").lower()
        ls = doc.get("logsource") or {}
        cat = str(ls.get("category") or "other")
        prod = str(ls.get("product") or "other")
        tags = [str(t) for t in (doc.get("tags") or []) if str(t).startswith("attack.")]
        tactics = [t.replace("attack.", "") for t in tags if not re.match(r"^attack\.t\d+", t)]

        sev_all[lvl] += 1
        status_all[st] += 1
        if rel_path in covered_paths:
            sev_cov[lvl] += 1
        if rel_path in activated_paths:
            sev_act[lvl] += 1
            cat_act[cat] += 1
            prod_act[prod] += 1
            for tac in tactics:
                tactic_act[tac] += 1
        for ename in ("sqlite", "opensearch_ci", "splunk"):
            if rel_path in eng_raw_maps[ename]:
                sev_eng_act[ename][lvl] += 1
            if rel_path in eng_div_paths[ename]:
                sev_eng_div[ename][lvl] += 1
        if rel_path in strict_div_paths:
            sev_div[lvl] += 1
            status_div[st] += 1
            cat_div[cat] += 1
            prod_div[prod] += 1
            for tac in tactics:
                tactic_div[tac] += 1

    out = {
        "totals": {
            "all_sigmahq_rules": len(all_paths),
            "schema_covered_rules": len(covered_paths),
            "activated_real_rules": len(activated_paths),
            "strict_divergent_unique_rules": len(strict_div_paths),
            "opensearch_default_divergent_unique_rules": len(def_div_paths),
        },
        "by_severity": {
            k: {
                "all_corpus": sev_all[k],
                "schema_covered": sev_cov[k],
                "activated": sev_act[k],
                "strict_divergent": sev_div[k],
                "divergent_pct_of_activated": round(100.0 * sev_div[k] / max(1, sev_act[k]), 2),
                "sqlite_activated": sev_eng_act["sqlite"][k],
                "sqlite_divergent": sev_eng_div["sqlite"][k],
                "sqlite_pct": round(100.0 * sev_eng_div["sqlite"][k] / max(1, sev_eng_act["sqlite"][k]), 2),
                "opensearch_ci_activated": sev_eng_act["opensearch_ci"][k],
                "opensearch_ci_divergent": sev_eng_div["opensearch_ci"][k],
                "opensearch_ci_pct": round(100.0 * sev_eng_div["opensearch_ci"][k] / max(1, sev_eng_act["opensearch_ci"][k]), 2),
                "splunk_activated": sev_eng_act["splunk"][k],
                "splunk_divergent": sev_eng_div["splunk"][k],
                "splunk_pct": round(100.0 * sev_eng_div["splunk"][k] / max(1, sev_eng_act["splunk"][k]), 2),
            }
            for k in sorted(set(sev_all) | set(sev_div))
        },
        "by_status": {
            k: {"all_corpus": status_all[k], "strict_divergent": status_div[k]}
            for k in sorted(set(status_all) | set(status_div))
        },
        "top_categories_divergent": [
            {
                "category": k,
                "activated": cat_act[k],
                "strict_divergent": v,
                "divergent_pct_of_activated": round(100.0 * v / max(1, cat_act[k]), 2),
            }
            for k, v in cat_div.most_common(15)
        ],
        "by_product_divergent": [
            {
                "product": k,
                "activated": prod_act[k],
                "strict_divergent": v,
                "divergent_pct_of_activated": round(100.0 * v / max(1, prod_act[k]), 2),
            }
            for k, v in prod_div.most_common(10)
        ],
        "top_mitre_tactics_divergent": [
            {"tactic": k, "activated": tactic_act[k], "strict_divergent": v}
            for k, v in tactic_div.most_common(12)
        ],
    }
    (results_dir / "e2_metadata_impact_breakdown.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def audit_residual_and_runtime_errors(results_dir: Path) -> dict[str, Any]:
    """Identify and explain all residual unfixed SQLite/Splunk rules and OpenSearch runtime failures."""
    rules = {
        r["rule_key"]: r
        for r in load_rules(results_dir / "e2_corpus_full.jsonl", Path("data/raw_corpus/sigma"))
    }
    oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_oracle_full.jsonl").read_text().splitlines() if l.strip())
    }
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip()
    ]
    batch = load_batch(Path("data/canonical_batch_full.jsonl"))

    # 1. SQLite residual rules
    sq_eng = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq_eng.reset_and_ingest(batch)
    sq_residuals = []
    for d in divs:
        if d["engine"] != "sqlite" or d["source"] != "real_sigmahq":
            continue
        rkey = d["rule_key"]
        sr = SigmaRule.from_yaml(rules[rkey]["yaml_text"])
        orig_q = d["compiled_query"]
        rep = verify_and_rewrite(sr, "sqlite", orig_q, policy_mode="block")
        rewrites = [rw for rw in rep.rewrites if rw.action == "REWRITTEN" and rw.rewritten_query]
        if not rewrites:
            sq_residuals.append({"rule_key": rkey, "reason": "no_rewrite_emitted", "findings": [f.code for f in rep.findings]})
            continue
        rew_q = rewrites[-1].rewritten_query
        assert rew_q is not None
        res_new = sq_eng.run_query(rew_q)
        o_ids = set(oracle[rkey]["matched_ids"])
        rem_fn = sorted(o_ids - set(res_new.matched_ids))
        rem_fp = sorted(set(res_new.matched_ids) - o_ids)
        if rem_fn or rem_fp:
            sq_residuals.append(
                {
                    "rule_key": rkey,
                    "title": d["title"],
                    "secondary_class": d["secondary_class"],
                    "orig_fn_count": d["fn_count"],
                    "orig_fp_count": d["fp_count"],
                    "residual_fn_count": len(rem_fn),
                    "residual_fp_count": len(rem_fp),
                    "residual_fn_ids": rem_fn[:5],
                    "residual_fp_ids": rem_fp[:5],
                    "orig_query": orig_q[:400],
                    "rewritten_query": rew_q[:400],
                }
            )
    sq_eng.close()

    # 2. Splunk unrewritable & residual rules from differential summary + raw
    raw_spl = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_splunk_full.jsonl").read_text().splitlines() if l.strip())
    }
    spl_summary = []
    for d in divs:
        if d["engine"] != "splunk" or d["source"] != "real_sigmahq":
            continue
        full_q = d["compiled_query"]
        sr_sp = SigmaRule.from_yaml(rules[d["rule_key"]]["yaml_text"])
        rep_sp = verify_and_rewrite(sr_sp, "splunk", full_q, policy_mode="block")
        rws_sp = [rw for rw in rep_sp.rewrites if rw.action == "REWRITTEN" and rw.rewritten_query]
        rew_full = rws_sp[-1].rewritten_query if rws_sp else None
        m = re.match(r'^search index=sigtrans sourcetype="sigtrans:canonical"\s+(.*?)\s*\|\s*table event_id$', full_q, flags=re.DOTALL)
        inner = m.group(1) if m else full_q
        rew_inner = None
        if rew_full:
            m2 = re.match(r'^search index=sigtrans sourcetype="sigtrans:canonical"\s+(.*?)\s*\|\s*table event_id$', rew_full, flags=re.DOTALL)
            rew_inner = m2.group(1) if m2 else rew_full
        spl_summary.append(
            {
                "rule_key": d["rule_key"],
                "title": d["title"],
                "secondary_class": d["secondary_class"],
                "fn_count": d["fn_count"],
                "fp_count": d["fp_count"],
                "rewritable_by_bounded_splunk_rule": bool(rew_inner and rew_inner != inner),
                "orig_inner_snippet": inner[:240],
                "rew_inner_snippet": rew_inner[:240] if (rew_inner and rew_inner != inner) else None,
            }
        )

    # 3. OpenSearch CI runtime errors
    os_errors = []
    for l in (results_dir / "raw_opensearch_ci_full.jsonl").read_text().splitlines():
        if not l.strip():
            continue
        r = json.loads(l)
        if r.get("source") == "real_sigmahq" and r.get("exec_status") != "OK":
            os_errors.append(
                {
                    "rule_key": r["rule_key"],
                    "exec_status": r["exec_status"],
                    "compiled_query_bytes": len(json.dumps(r.get("compiled_query", ""))),
                    "error": r.get("error"),
                }
            )

    out = {
        "sqlite_residual_rules_count": len(sq_residuals),
        "sqlite_residual_rules": sq_residuals,
        "splunk_real_divergences_rewrite_coverage": spl_summary,
        "opensearch_ci_runtime_errors_count": len(os_errors),
        "opensearch_ci_runtime_errors": os_errors,
    }
    (results_dir / "e11_residual_error_audit.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def compute_e11_ablation(results_dir: Path) -> dict[str, Any]:
    """Measure per-warning-rule TP contribution and clean-safe FP/false-block rate + policy-mode rates."""
    rules = {
        r["rule_key"]: r
        for r in load_rules(results_dir / "e2_corpus_full.jsonl", Path("data/raw_corpus/sigma"))
    }
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip()
    ]
    div_set = {(d["engine"], d["rule_key"]) for d in divs}

    backends = {
        "sqlite": sqliteBackend(),
        "opensearch": OpensearchLuceneBackend(),
        "splunk": SplunkBackend(),
    }

    oracle = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_oracle_full.jsonl").read_text().splitlines() if l.strip())
    }
    all_detector_codes = [
        "W_SQLITE_EXACT_CASE_SENSITIVE",
        "W_CIDR_PREFIX_APPROX",
        "W_KEYWORD_TOKEN_BOUNDARY",
        "W_CIDR_LITERAL_ON_KEYWORD",
        "W_SPLUNK_NULL_PRESENCE",
        "W_SPLUNK_NEGATED_NULL_MATCH",
        "W_LUCENE_REGEX_COMPLEXITY",
        "W_OPENSEARCH_CASE_REGEX_VS_NORMALIZER",
        "W_SPLUNK_IN_MULTI_WILDCARD",
        "W_REGEX_DOT_NEWLINE",
        "W_SPLUNK_REX_BACKSLASH",
        "W_SPLUNK_KEYWORD_RAW_REX",
        "W_OPENSEARCH_ANALYZER_TOKENIZATION",
        "W_SQLITE_NEGATION_THREE_VALUED",
        "W_ARRAY_NULL_SEMANTICS",
        "W_FIELDREF_UNSUPPORTED",
    ]
    rule_tp: collections.Counter[str] = collections.Counter()
    rule_clean_block_activated: collections.Counter[str] = collections.Counter()
    rule_clean_warn_activated: collections.Counter[str] = collections.Counter()
    rule_dormant_high_raw: collections.Counter[str] = collections.Counter()
    rule_dormant_block_net: collections.Counter[str] = collections.Counter()
    policy_counts = {
        m: {
            "unsafe_flagged": 0,
            "unsafe_total": 0,
            "activated_clean_blocked": 0,
            "activated_clean_rewritten": 0,
            "activated_clean_warned": 0,
            "activated_clean_total": 0,
            "activated_nondiv_risky_total": 0,
            "activated_nondiv_risky_blocked": 0,
            "activated_nondiv_risky_rewritten": 0,
            "activated_nondiv_risky_warned": 0,
            "dormant_latent_blocked": 0,
            "dormant_total": 0,
        }
        for m in ("report", "warn", "block")
    }

    for rkey, rmeta in rules.items():
        if rmeta["source"] != "real_sigmahq":
            continue
        sr = SigmaRule.from_yaml(rmeta["yaml_text"])
        feat = rmeta.get("features", {})
        mods = set(feat.get("modifiers", []))
        is_clean = (
            not feat.get("has_null")
            and not feat.get("has_regex")
            and "cidr" not in mods
            and "fieldref" not in mods
        )
        is_activated = bool(oracle.get(rkey, {}).get("matched_ids"))
        for eng_label, backend in backends.items():
            raw_eng = "opensearch_ci" if eng_label == "opensearch" else eng_label
            try:
                q = backend.convert_rule(sr)[0]
            except Exception:
                continue
            rep_blk = verify_and_rewrite(sr, eng_label, q, policy_mode="block")
            codes_all = {f.code for f in rep_blk.findings}
            codes_high = {f.code for f in rep_blk.findings if f.severity == "HIGH"}
            is_div = (raw_eng, rkey) in div_set

            if is_div:
                for c in codes_all:
                    rule_tp[c] += 1
            elif is_clean and is_activated:
                for c in codes_high:
                    rule_clean_block_activated[c] += 1
                for c in (codes_all - codes_high):
                    rule_clean_warn_activated[c] += 1
            elif not is_activated:
                for c in codes_high:
                    rule_dormant_high_raw[c] += 1
                if rep_blk.status == "BLOCK":
                    # Attribute net dormant blocks accurately to unmitigated HIGH findings.
                    unmitigated_codes = {
                        f.code
                        for f in rep_blk.findings
                        if f.severity == "HIGH" and (f.code, f.field) not in rep_blk.mitigated_findings
                    }
                    for c in unmitigated_codes:
                        rule_dormant_block_net[c] += 1

            for mode in ("report", "warn", "block"):
                rep = verify_and_rewrite(sr, eng_label, q, policy_mode=mode)
                if is_div:
                    policy_counts[mode]["unsafe_total"] += 1
                    if rep.status in ("WARN", "BLOCK", "REWRITTEN"):
                        policy_counts[mode]["unsafe_flagged"] += 1
                elif is_clean and is_activated:
                    policy_counts[mode]["activated_clean_total"] += 1
                    if rep.status == "BLOCK":
                        policy_counts[mode]["activated_clean_blocked"] += 1
                    elif rep.status == "REWRITTEN":
                        policy_counts[mode]["activated_clean_rewritten"] += 1
                    elif rep.status == "WARN":
                        policy_counts[mode]["activated_clean_warned"] += 1
                elif is_activated and not is_clean:
                    policy_counts[mode]["activated_nondiv_risky_total"] += 1
                    if rep.status == "BLOCK":
                        policy_counts[mode]["activated_nondiv_risky_blocked"] += 1
                    elif rep.status == "REWRITTEN":
                        policy_counts[mode]["activated_nondiv_risky_rewritten"] += 1
                    elif rep.status == "WARN":
                        policy_counts[mode]["activated_nondiv_risky_warned"] += 1
                elif not is_activated:
                    policy_counts[mode]["dormant_total"] += 1
                    if rep.status == "BLOCK":
                        policy_counts[mode]["dormant_latent_blocked"] += 1

    all_codes = list(dict.fromkeys(all_detector_codes + sorted(set(rule_tp) | set(rule_clean_block_activated) | set(rule_clean_warn_activated) | set(rule_dormant_high_raw))))
    out = {
        "per_rule_ablation": [
            {
                "rule_code": c,
                "unsafe_divergent_hits": rule_tp[c],
                "activated_clean_high_blocks": rule_clean_block_activated[c],
                "activated_clean_medium_warns": rule_clean_warn_activated[c],
                "dormant_unactivated_latent_blocks": rule_dormant_block_net[c],
                "dormant_high_raw_triggers": rule_dormant_high_raw[c],
            }
            for c in all_codes
        ],
        "policy_modes": policy_counts,
    }
    (results_dir / "e11_rule_ablation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def main() -> None:
    results_dir = Path("results")
    meta = compute_metadata_impact(results_dir, Path("data/raw_corpus/sigma"))
    resid = audit_residual_and_runtime_errors(results_dir)
    abl = compute_e11_ablation(results_dir)
    print("Metadata totals:", json.dumps(meta["totals"], indent=2))
    print("By severity:", json.dumps(meta["by_severity"], indent=2))
    print("SQLite residual count:", resid["sqlite_residual_rules_count"], "OS errors:", resid["opensearch_ci_runtime_errors_count"])
    print("Ablation summary:", json.dumps(abl, indent=2))


if __name__ == "__main__":
    main()
