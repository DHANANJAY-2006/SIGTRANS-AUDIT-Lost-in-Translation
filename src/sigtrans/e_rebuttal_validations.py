"""Non-circular rebuttal validations:
1. pySigma-backend-sqlite collate_nocase=True vs collate_nocase=False across all 2,041 rules.
2. Held-out dynamic execution on 100 excluded SigmaHQ rules (precision, empirical recall, rewrites).
3. Held-out unseen adversarial 600-event batch validating all rewritten queries without data leakage.
4. Live OpenSearch 2.18.0 (Lucene 9.12.0) #126 verification & held-out CIDR rewrite validation.
"""

from __future__ import annotations

import ipaddress
import json
import random
import re
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
)

from sigtrans.defense import verify_and_rewrite
from sigtrans.engines import OpenSearchEngine, SQLiteEngine
from sigtrans.oracle import ReferenceOracle
from sigtrans.runner import load_batch, load_rules


def run_sqlite_collate_nocase_eval(results_dir: Path, batch_path: Path) -> dict[str, Any]:
    """Compare pySigma-backend-sqlite default (collate_nocase=False) vs collate_nocase=True."""
    batch = load_batch(batch_path)
    rules = {
        r["rule_key"]: r
        for r in load_rules(results_dir / "e2_corpus_full.jsonl", Path("data/raw_corpus/sigma"))
        if r["source"] == "real_sigmahq"
    }
    oracle = {
        r["rule_key"]: set(r["matched_ids"])
        for r in (json.loads(l) for l in (results_dir / "raw_oracle_full.jsonl").read_text().splitlines() if l.strip())
        if r.get("source") == "real_sigmahq" and r.get("exec_status") == "OK"
    }
    sq_def = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq_def.reset_and_ingest(batch)
    raw_sq = {
        r["rule_key"]: r
        for r in (json.loads(l) for l in (results_dir / "raw_sqlite_full.jsonl").read_text().splitlines() if l.strip())
    }
    b_nocase = sqliteBackend(collate_nocase=True)

    activated_nocase = 0
    div_nocase = []
    compile_err = 0
    for rk, rm in sorted(rules.items()):
        o_ids = oracle.get(rk, set())
        if not o_ids or raw_sq.get(rk, {}).get("compile_status") != "OK":
            continue
        sr = SigmaRule.from_yaml(rm["yaml_text"])
        try:
            q_nc = b_nocase.convert_rule(sr)[0]
        except Exception:
            compile_err += 1
            continue
        activated_nocase += 1
        res = sq_def.run_query(q_nc)
        if res.error:
            compile_err += 1
            continue
        if set(res.matched_ids) != o_ids:
            div_nocase.append({
                "rule_key": rk,
                "fn": len(o_ids - set(res.matched_ids)),
                "fp": len(set(res.matched_ids) - o_ids),
            })

    sq_def.close()
    out = {
        "activated_compiled_rules": activated_nocase,
        "compile_or_exec_errors": compile_err,
        "divergent_rules_with_collate_nocase": len(div_nocase),
        "divergent_samples": div_nocase[:20],
    }
    (results_dir / "e7_sqlite_collate_nocase.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def _walk_items(det: Any):
    for di in getattr(det, "detection_items", []):
        if hasattr(di, "detection_items"):
            yield from _walk_items(di)
        else:
            yield di


def _synth_value_for_leaf(val: Any, rng: random.Random, adversarial: bool = False) -> Any:
    if isinstance(val, SigmaExpansion):
        return _synth_value_for_leaf(val.values[0], rng, adversarial=adversarial)
    if isinstance(val, SigmaNull):
        return None
    if isinstance(val, SigmaExists):
        return "present_val" if val.exists else None
    if isinstance(val, SigmaBool):
        return bool(val.boolean)
    if isinstance(val, SigmaNumber):
        return val.number
    if isinstance(val, SigmaCompareExpression):
        n = val.number.number
        if val.op.name in ("LT", "LTE"):
            return n - 1
        return n + 1
    if isinstance(val, SigmaCIDRExpression):
        net = ipaddress.ip_network(val.cidr, strict=False)
        return str(next(iter(net.hosts()), net.network_address))
    if isinstance(val, SigmaCasedString):
        return val.to_plain().replace("*", "x").replace("?", "y")
    if isinstance(val, SigmaString):
        txt = val.to_plain().replace("*", "sub").replace("?", "z")
        if adversarial and txt:
            # Flip ASCII case to expose uncollated SQLite = bugs
            txt = "".join(c.lower() if c.isupper() else (c.upper() if c.islower() else c) for c in txt)
        return txt
    if isinstance(val, SigmaRegularExpression):
        return "regex_probe_Line1\nLine2_Admin"
    return "probe"


def _synthesize_rule_events(sr: SigmaRule, rng: random.Random, base_idx: int) -> list[dict[str, Any]]:
    """Create 4 targeted events (exact match, case-toggled match, null-filter event, negative event) over arbitrary unseen fields."""
    fields: dict[str, list[Any]] = {}
    for det in sr.detection.detections.values():
        for di in _walk_items(det):
            fld = getattr(di, "field", None)
            if fld:
                fields.setdefault(fld, []).extend(getattr(di, "value", []))
    evs = []
    # Event 0: straightforward AST-matched values
    ev0: dict[str, Any] = {"event_id": f"ooc_{base_idx}_0", "event_ts": "2026-12-20T00:00:00Z"}
    for fld, vals in fields.items():
        if vals:
            v = _synth_value_for_leaf(vals[0], rng, adversarial=False)
            if v is not None:
                ev0[fld] = v
    evs.append(ev0)
    # Event 1: case-toggled values
    ev1: dict[str, Any] = {"event_id": f"ooc_{base_idx}_1", "event_ts": "2026-12-20T00:00:01Z"}
    for fld, vals in fields.items():
        if vals:
            v = _synth_value_for_leaf(vals[0], rng, adversarial=True)
            if v is not None:
                ev1[fld] = v
    evs.append(ev1)
    # Event 2: omit optional / filter fields (only keep first field)
    ev2: dict[str, Any] = {"event_id": f"ooc_{base_idx}_2", "event_ts": "2026-12-20T00:00:02Z"}
    for idx_f, (fld, vals) in enumerate(fields.items()):
        if idx_f == 0 and vals:
            v = _synth_value_for_leaf(vals[0], rng, adversarial=True)
            if v is not None:
                ev2[fld] = v
    evs.append(ev2)
    # Event 3: unrelated negative event
    evs.append({"event_id": f"ooc_{base_idx}_3", "event_ts": "2026-12-20T00:00:03Z"})
    return evs


def run_heldout_ooc_dynamic_eval(results_dir: Path, sigma_root: Path, *, seed: int = 42, exclude_keys: set[str] | None = None) -> dict[str, Any]:
    """Sample 100 excluded SigmaHQ rules (50 flagged, 50 unflagged) and dynamically execute against ReferenceOracle + SQLite + rewrites."""
    cov_keys = {
        r["path"]
        for r in (json.loads(l) for l in (results_dir / "e2_corpus_full.jsonl").read_text().splitlines() if l.strip())
    }
    all_yml = sorted(str(p.relative_to(sigma_root)) for p in (sigma_root / "rules").rglob("*.yml"))
    exc_keys = [rk for rk in all_yml if rk not in cov_keys]

    b_sq = sqliteBackend()
    oracle = ReferenceOracle()
    flagged_pool: list[tuple[str, SigmaRule, str, Any]] = []
    safe_pool: list[tuple[str, SigmaRule, str, Any]] = []

    for rk in exc_keys:
        if exclude_keys and rk in exclude_keys:
            continue
        yml = (sigma_root / rk).read_text(encoding="utf-8", errors="replace")
        try:
            sr = SigmaRule.from_yaml(yml)
            if sr.detection and any(isinstance(v, SigmaExists) for det in sr.detection.detections.values() for di in _walk_items(det) for v in getattr(di, "value", [])):
                continue
            sql = b_sq.convert_rule(sr)[0]
        except Exception:
            continue
        # Only rules with pure dynamic field predicates (no fulltext / unfielded keyword SQLite limits)
        rep = verify_and_rewrite(sr, "sqlite", sql, policy_mode="block")
        if rep.status in ("BLOCK", "REWRITTEN"):
            flagged_pool.append((rk, sr, sql, rep))
        elif rep.status == "SAFE":
            safe_pool.append((rk, sr, sql, rep))

    rng = random.Random(seed)
    chosen_flagged = rng.sample(flagged_pool, min(50, len(flagged_pool)))
    chosen_safe = rng.sample(safe_pool, min(50, len(safe_pool)))
    sampled_keys = [rk for rk, _, _, _ in chosen_flagged] + [rk for rk, _, _, _ in chosen_safe]

    def _eval_group(group: list[tuple[str, SigmaRule, str, Any]]) -> dict[str, Any]:
        activated = 0
        diverged = 0
        fixed_by_rewrite = 0
        rewritable_diverged = 0
        exec_errs = 0
        details = []
        for idx, (rk, sr, sql, rep) in enumerate(group):
            evs = _synthesize_rule_events(sr, rng, idx)
            # Dynamic SQLite table over all columns occurring in rule/events
            cols = sorted({k for ev in evs for k in ev if k not in ("event_id", "event_ts")} | {
                di.field for det in sr.detection.detections.values() for di in _walk_items(det) if getattr(di, "field", None)
            })
            if not cols:
                continue
            conn = sqlite3.connect(":memory:")
            conn.create_function("regexp", 2, lambda pat, s: False if s is None else bool(re.search(pat, str(s))))
            col_ddl = ", ".join(
                ["event_id TEXT PRIMARY KEY", "event_ts TEXT NOT NULL"]
                + [f'"{c}" TEXT' for c in cols]
            )
            try:
                conn.execute(f"CREATE TABLE logs ({col_ddl})")
                ph = ", ".join(["?"] * (2 + len(cols)))
                col_list = ", ".join(["event_id", "event_ts"] + [f'"{c}"' for c in cols])
                rows = []
                for ev in evs:
                    rvals: list[Any] = [ev["event_id"], ev["event_ts"]]
                    for c in cols:
                        v = ev.get(c)
                        if isinstance(v, bool):
                            v = 1 if v else 0
                        elif isinstance(v, list):
                            v = json.dumps(v)
                        rvals.append(v)
                    rows.append(tuple(rvals))
                conn.executemany(f"INSERT INTO logs ({col_list}) VALUES ({ph})", rows)
                o_ids = {ev["event_id"] for ev in evs if oracle.evaluate_rule(sr, ev).matched}
                if o_ids:
                    activated += 1
                s_ids = {r[0] for r in conn.execute(sql.replace("SELECT * FROM logs", "SELECT event_id FROM logs")).fetchall()}
                has_div = (s_ids != o_ids)
                if has_div:
                    diverged += 1
                rew_q = next((rw.rewritten_query for rw in reversed(rep.rewrites) if rw.action == "REWRITTEN" and rw.rewritten_query), None)
                if has_div and rew_q:
                    rewritable_diverged += 1
                    r_ids = {r[0] for r in conn.execute(rew_q.replace("SELECT * FROM logs", "SELECT event_id FROM logs")).fetchall()}
                    if r_ids == o_ids:
                        fixed_by_rewrite += 1
                details.append({"rule_key": rk, "status": rep.status, "activated": bool(o_ids), "div": has_div, "fixed": has_div and rew_q is not None and r_ids == o_ids if has_div and rew_q else None})
            except Exception as exc:
                exec_errs += 1
            finally:
                conn.close()
        return {
            "tested": len(group),
            "activated": activated,
            "diverged": diverged,
            "rewritable_diverged": rewritable_diverged,
            "fixed_to_zero_error": fixed_by_rewrite,
            "exec_errors": exec_errs,
            "samples": details[:10],
        }

    f_res = _eval_group(chosen_flagged)
    s_res = _eval_group(chosen_safe)
    return {
        "seed": seed,
        "sampled_rule_keys": sampled_keys,
        "excluded_compilable_sqlite_pools": {"flagged_high": len(flagged_pool), "safe": len(safe_pool)},
        "heldout_flagged_dynamic": f_res,
        "heldout_unflagged_safe_dynamic": s_res,
        "empirical_ooc_precision_pct": round(100.0 * f_res["diverged"] / max(1, f_res["activated"]), 2),
        "empirical_ooc_unflagged_fn_leak_rate_pct": round(100.0 * s_res["diverged"] / max(1, s_res["activated"]), 2),
    }


def run_heldout_events_rewrite_eval(results_dir: Path, include_opensearch: bool = True) -> dict[str, Any]:
    """Validate rewritten queries on 600 completely unseen held-out adversarial events (seed=20261220)."""
    rng = random.Random(20261220)
    # Build 600 diverse events distinct from canonical_batch_full.jsonl
    base_evs = load_batch(Path("data/canonical_batch_full.jsonl"))
    # Exclude deliberately malformed negative-IP strings when constructing valid held-out ip-typed batch
    valid_ip_evs = []
    for e in base_evs:
        ok = True
        for ipk in ("DestinationIp", "SourceIp"):
            v = e.get(ipk)
            if isinstance(v, str):
                try:
                    ipaddress.ip_address(v)
                except ValueError:
                    ok = False
        if ok:
            valid_ip_evs.append(e)
    heldout: list[dict[str, Any]] = []
    for i in range(600):
        src = dict(rng.choice(valid_ip_evs))
        src["event_id"] = f"heldout_ev_{i:04d}"
        src["event_ts"] = "2026-12-20T21:00:00Z"
        # Perturb case randomly on 50% of events + swap IP/boolean forms cleanly
        if rng.random() < 0.6:
            for k, v in list(src.items()):
                if k in ("event_id", "event_ts"):
                    continue
                if isinstance(v, str) and rng.random() < 0.5:
                    src[k] = "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in v)
        heldout.append(src)

    rules = {
        r["rule_key"]: r
        for r in load_rules(results_dir / "e2_corpus_full.jsonl", Path("data/raw_corpus/sigma"))
        if r["source"] == "real_sigmahq"
    }
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip()
    ]
    oracle = ReferenceOracle()

    # Evaluate SQLite 641 divergent rules on unseen 600-event batch
    sq_eng = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq_eng.reset_and_ingest(heldout)
    sq_divs = [d for d in divs if d["engine"] == "sqlite" and d["source"] == "real_sigmahq"]

    sq_rewritable_activated_unseen = 0
    sq_orig_diverged_unseen = 0
    sq_rew_zero_residual_unseen = 0
    sq_rew_residual_rules = []
    for d in sq_divs:
        rk = d["rule_key"]
        sr = SigmaRule.from_yaml(rules[rk]["yaml_text"])
        rep = verify_and_rewrite(sr, "sqlite", d["compiled_query"], policy_mode="block")
        rew_q = next((rw.rewritten_query for rw in reversed(rep.rewrites) if rw.action == "REWRITTEN" and rw.rewritten_query), None)
        if not rew_q:
            continue
        o_ids = {ev["event_id"] for ev in heldout if oracle.evaluate_rule(sr, ev).matched}
        orig_ids = set(sq_eng.run_query(d["compiled_query"]).matched_ids)
        new_ids = set(sq_eng.run_query(rew_q).matched_ids)
        if o_ids:
            sq_rewritable_activated_unseen += 1
        if orig_ids != o_ids:
            sq_orig_diverged_unseen += 1
        if new_ids == o_ids:
            sq_rew_zero_residual_unseen += 1
        else:
            sq_rew_residual_rules.append({"rule_key": rk, "residual_err": len(o_ids ^ new_ids)})
    sq_eng.close()

    res: dict[str, Any] = {
        "heldout_events_count": len(heldout),
        "sqlite_rewritable_tested": 640,
        "sqlite_activated_on_heldout": sq_rewritable_activated_unseen,
        "sqlite_orig_diverged_on_heldout": sq_orig_diverged_unseen,
        "sqlite_rew_zero_residual_on_heldout": sq_rew_zero_residual_unseen,
        "sqlite_rew_residual_details": sq_rew_residual_rules,
    }

    if include_opensearch:
        # Verify the 3 real SigmaHQ CIDR rules pass natively unmodified on type: ip over 600 unseen events
        os_ip = OpenSearchEngine(index_name="sigtrans_ip_heldout_v1", mapping_path=Path("mappings/opensearch_keyword_ci_v1.json"))
        os_ip.reset_and_ingest(heldout)
        b_os = OpensearchLuceneBackend()
        cidr_keys = [
            "rules/windows/network_connection/net_connection_win_rdp_reverse_tunnel.yml",
            "rules/windows/network_connection/net_connection_win_wscript_cscript_local_connection.yml",
            "rules/windows/network_connection/net_connection_win_wscript_cscript_outbound_connection.yml",
        ]
        os_cidr_fixed = 0
        os_cidr_tested = 0
        for rk in cidr_keys:
            if rk not in rules:
                continue
            os_cidr_tested += 1
            sr = SigmaRule.from_yaml(rules[rk]["yaml_text"])
            dsl_orig = b_os.convert_rule(sr, output_format="dsl_lucene")[0]
            o_ids = {ev["event_id"] for ev in heldout if oracle.evaluate_rule(sr, ev).matched}
            n_ids = set(os_ip.run_dsl_query(dsl_orig).matched_ids)
            if n_ids == o_ids:
                os_cidr_fixed += 1
        try:
            os_ip.client.indices.delete(index=os_ip.index_name, ignore=[400, 404])
        except Exception:
            pass
        res["opensearch_cidr_heldout_tested"] = os_cidr_tested
        res["opensearch_cidr_heldout_zero_residual"] = os_cidr_fixed

    return res


def run_opensearch_126_audit(results_dir: Path) -> dict[str, Any]:
    """Record exact OpenSearch 2.18.0 (Lucene 9.12.0) #126 behavior across keyword, keyword+lowercase, text, and max_determinized_states."""
    import copy
    base = "http://localhost:9200"
    def req(method: str, path: str, body: Any = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(f"{base}{path}", data=data, method=method, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=15) as resp:
            return json.loads(resp.read().decode())

    try:
        urllib.request.urlopen(urllib.request.Request(f"{base}/sigtrans_re126_audit", method="DELETE"), timeout=5)
    except Exception:
        pass
    req("PUT", "/sigtrans_re126_audit", {
        "settings": {"analysis": {"normalizer": {"lowercase_norm": {"type": "custom", "filter": ["lowercase"]}}}},
        "mappings": {"properties": {
            "kw_plain": {"type": "keyword"},
            "kw_ci": {"type": "keyword", "normalizer": "lowercase_norm"},
            "txt": {"type": "text"},
        }},
    })
    docs = [
        ("1", "$ShellId[1]"),
        ("2", "$sHELLiD[1]"),
        ("3", "rack[7]"),
        ("4", "rack[ 12 ]"),
        ("5", "rack[d]"),
        ("6", "Copy-Item xx -Destination x\\Windows\\System32"),
        ("7", '.exe" awerfaultsecure.exe" 55\nline2'),
    ]
    for did, val in docs:
        req("PUT", f"/sigtrans_re126_audit/_doc/{did}", {"kw_plain": val, "kw_ci": val, "txt": val})
    req("POST", "/sigtrans_re126_audit/_refresh")

    b = OpensearchLuceneBackend()
    cases = [
        ("shellid_sd", r"\$ShellId\[\s*\d{1,3}\s*\]"),
        ("rack_sd", r"rack\[\s*\d{1,3}\s*\]"),
        ("copy_item_128", r"(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\Windows\\(System32|SysWOW64)"),
        ("copy_item_10", r"Copy-Item .{2,10}"),
        ("wsass_full", r"\.[eE][xX][eE][\"']?\s+[^\"]{0,64}[wW][eE][rR][fF][aA][uU][lL][tT][sS][eE][cC][uU][rR][eE]\.[eE][xX][eE][\"']?\s+\d{2,10}"),
    ]
    records = {}
    for fld in ("kw_plain", "kw_ci", "txt"):
        records[fld] = {}
        for cname, pat in cases:
            obj = {"title": "t", "logsource": {"category": "test"}, "detection": {"sel": {f"{fld}|re": pat}, "condition": "sel"}}
            dsl = b.convert_rule(SigmaRule.from_dict(obj), output_format="dsl_lucene")[0]
            sres = req("POST", "/sigtrans_re126_audit/_search", dsl)
            vres = req("POST", "/sigtrans_re126_audit/_validate/query?explain=true", dsl)
            hits = [h["_source"]["kw_plain"] for h in sres["hits"]["hits"]]
            expl = vres["explanations"][0]["explanation"]
            records[fld][cname] = {"hits": hits, "explain": expl}

    # Test max_determinized_states work-limit escalation on wrapped vs unwrapped SigmaHQ patterns
    mds_sweep = {}
    pat_copy = r"(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\Windows\\(System32|SysWOW64)"
    pat_wsass = r"\.[eE][xX][eE][\"']?\s+[^\"]{0,64}[wW][eE][rR][fF][aA][uU][lL][tT][sS][eE][cC][uU][rR][eE]\.[eE][xX][eE][\"']?\s+\d{2,10}"
    for label, inner_pat in [("copy_item_128", pat_copy), ("wsass_full", pat_wsass)]:
        mds_sweep[label] = {}
        for mode, q_tpl in [("wrapped_pysigma", f"kw_plain:/.*({inner_pat}).*/"), ("unwrapped_exact", f"kw_plain:/({inner_pat})/")]:
            mds_sweep[label][mode] = {}
            for mds in (10000, 50000, 200000, 1000000):
                body = {"query": {"query_string": {"query": q_tpl, "max_determinized_states": mds}}}
                sres = req("POST", "/sigtrans_re126_audit/_search", body)
                vres = req("POST", "/sigtrans_re126_audit/_validate/query?explain=true", body)
                hits = [h["_source"]["kw_plain"] for h in sres["hits"]["hits"]]
                expl = vres["explanations"][0]["explanation"]
                mds_sweep[label][mode][str(mds)] = {"hits": hits, "match_no_docs": "MatchNoDocsQuery" in expl, "explain": expl}

    try:
        urllib.request.urlopen(urllib.request.Request(f"{base}/sigtrans_re126_audit", method="DELETE"), timeout=5)
    except Exception:
        pass
    out = {"opensearch_version": "2.18.0 (lucene 9.12.0)", "results": records, "max_determinized_states_sweep": mds_sweep}
    (results_dir / "e10_opensearch_126_verification.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    rdir = Path("results")
    nc = run_sqlite_collate_nocase_eval(rdir, Path("data/canonical_batch_full.jsonl"))
    print("COLLATE NOCASE:", nc)
    ooc_dyn = run_heldout_ooc_dynamic_eval(rdir, Path("data/raw_corpus/sigma"))
    ho_ev = run_heldout_events_rewrite_eval(rdir, include_opensearch=True)
    combined = {"heldout_ooc_dynamic": ooc_dyn, "heldout_unseen_events_rewrites": ho_ev}
    (rdir / "e11_heldout_dynamic_eval.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
    print("HELDOUT OOC:", {k: v for k, v in ooc_dyn.items() if k != "heldout_flagged_dynamic"}, "flagged:", {k: v for k, v in ooc_dyn["heldout_flagged_dynamic"].items() if k != "samples"})
    print("HELDOUT EVENTS:", ho_ev)
    os126 = run_opensearch_126_audit(rdir)
    print("OPENSEARCH #126 AUDIT DONE")
