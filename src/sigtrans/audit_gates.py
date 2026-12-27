"""Automated Auditor for SIGTRANS-AUDIT Master Plan Gates (E0-E13)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_all(results_dir: Path) -> dict[str, Any]:
    parity = json.loads((results_dir / "e0_ingest_parity.json").read_text())
    e1 = json.loads((results_dir / "e1_compile_matrix" / "e1_summary.json").read_text())
    diff = json.loads((results_dir / "differential_summary.json").read_text())
    e11 = json.loads((results_dir / "e11_e12_defense_eval.json").read_text())
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences.jsonl").read_text().splitlines()
        if l.strip()
    ]

    strict_divs = [d for d in divs if d["engine"] in ("sqlite", "opensearch_ci", "splunk")]
    # Count distinct (engine, rule_key, event_id) witness tuples across strict baselines
    e4_witnesses = set()
    e5_witnesses = set()
    e6_witnesses = set()
    e7_classes = set()

    for d in strict_divs:
        ev_ids = set(d["fn_ids"]) | set(d["fp_ids"])
        sec = d["secondary_class"]
        strata = set(d.get("strata", []))
        if sec in ("null_missing_empty_negation", "array_semantics") or "E4" in strata or "null" in strata:
            for eid in ev_ids:
                e4_witnesses.add((d["engine"], d["rule_key"], eid))
        if sec in ("case_sensitivity", "case_unicode", "wildcard_token_boundary", "wildcard_newline", "escaping_backslash") or "E5" in strata:
            for eid in ev_ids:
                e5_witnesses.add((d["engine"], d["rule_key"], eid))
        if sec in ("regex_dialect", "escaping_backslash") or "E6" in strata:
            for eid in ev_ids:
                e6_witnesses.add((d["engine"], d["rule_key"], eid))
        if sec in ("cidr_ip", "bool_string_coercion", "modifier_composition", "field_reference") or "E7" in strata:
            e7_classes.add(sec)

    # Also count E5 analyzer sensitivity witnesses separately
    e5_analyzer_witnesses = sum(
        d["fn_count"] + d["fp_count"]
        for d in divs
        if d["engine"] == "opensearch_default"
    )

    e9_win = (Path("data/real_telemetry/windows/sysmon_raw.json")).exists()
    e9_lnx = (Path("data/real_telemetry/linux/audit_raw.log")).exists()
    e9_parity_p = results_dir / "e0_ingest_parity_e9.json"
    e9_diff_p = results_dir / "differential_summary_e9.json"
    e9_parity = json.loads(e9_parity_p.read_text()) if e9_parity_p.exists() else {}
    e9_diff = json.loads(e9_diff_p.read_text()) if e9_diff_p.exists() else {}

    diff_full_p = results_dir / "differential_summary_full.json"
    e11_full_p = results_dir / "e11_e12_defense_eval_full.json"
    diff_full = json.loads(diff_full_p.read_text()) if diff_full_p.exists() else {}
    e11_full = json.loads(e11_full_p.read_text()) if e11_full_p.exists() else {}

    report = {
        "gate_0_testbed_validity": {
            "all_engines_parity_ok": all(v.get("parity_ok") for v in parity.values()),
            "strict_engine_count": 3,
            "health_logs_saved": (results_dir / "e0_opensearch_health.json").exists()
            and (results_dir / "e0_splunk_health.xml").exists(),
            "PASS": all(v.get("parity_ok") for v in parity.values()),
        },
        "gate_1_semantic_signal": {
            "affected_real_rules_unique": diff["gate1_strict_mapping_only"]["affected_real_rules_unique"],
            "affected_real_rule_backend_pairs": diff["gate1_strict_mapping_only"]["affected_real_rule_backend_pairs"],
            "divergence_classes_count": len(diff["gate1_strict_mapping_only"]["divergence_classes_all"]),
            "PASS": diff["gate1_strict_mapping_only"]["affected_real_rules_unique"] >= 20
            and len(diff["gate1_strict_mapping_only"]["divergence_classes_all"]) >= 5,
        },
        "gate_1_semantic_signal_full": {
            "affected_real_rules_unique": diff_full.get("gate1_strict_mapping_only", {}).get("affected_real_rules_unique", 0),
            "affected_real_rule_backend_pairs": diff_full.get("gate1_strict_mapping_only", {}).get("affected_real_rule_backend_pairs", 0),
            "divergence_classes_count": len(diff_full.get("gate1_strict_mapping_only", {}).get("divergence_classes_all", [])),
            "PASS": diff_full.get("gate1_strict_mapping_only", {}).get("affected_real_rules_unique", 0) >= 20,
        },
        "experiment_witness_thresholds": {
            "E4_null_missing_empty_negation_witnesses": len(e4_witnesses),
            "E4_threshold_20_PASS": len(e4_witnesses) >= 20,
            "E5_strict_token_case_wildcard_witnesses": len(e5_witnesses),
            "E5_default_analyzer_witnesses_separate": e5_analyzer_witnesses,
            "E5_threshold_30_PASS": len(e5_witnesses) >= 30,
            "E6_regex_escaping_witnesses": len(e6_witnesses),
            "E6_threshold_10_PASS": len(e6_witnesses) >= 10,
            "E7_composition_classes": sorted(e7_classes),
            "E7_threshold_3_PASS": len(e7_classes) >= 3,
        },
        "gate_2_real_telemetry_e9": {
            "windows_sysmon_present": e9_win,
            "linux_auditd_present": e9_lnx,
            "provenance_present": Path("data/real_telemetry/provenance.json").exists(),
            "ingest_parity_ok": bool(e9_parity) and all(v.get("parity_ok") for v in e9_parity.values()),
            "strict_divergent_real_rules": e9_diff.get("gate1_strict_mapping_only", {}).get("affected_real_rules_unique", 0),
            "default_opensearch_divergent_real_rules": e9_diff.get("per_engine", {}).get("opensearch_default", {}).get("real_rules_divergent", 0),
            "PASS": e9_win and e9_lnx and bool(e9_parity) and all(v.get("parity_ok") for v in e9_parity.values()),
        },
        "gate_3_defense_validity": {
            "unsafe_recall_pct": e11["verifier_detection"]["unsafe_recall_pct"],
            "clean_safe_false_block_rate_pct": e11["verifier_detection"]["clean_safe_false_block_rate_pct"],
            "sqlite_fn_elimination_pct": e11["sqlite_bounded_rewrite"]["fn_elimination_pct_of_rewritable"],
            "PASS": e11["verifier_detection"]["unsafe_recall_pct"] == 100.0
            and e11["verifier_detection"]["clean_safe_false_block_rate_pct"] < 5.0
            and e11["sqlite_bounded_rewrite"]["fn_elimination_pct_of_rewritable"] >= 80.0,
        },
        "gate_3_defense_validity_full": {
            "unsafe_recall_pct": e11_full.get("verifier_detection", {}).get("unsafe_recall_pct", 0.0),
            "clean_safe_false_block_rate_pct": e11_full.get("verifier_detection", {}).get("clean_safe_false_block_rate_pct", 100.0),
            "sqlite_fn_elimination_pct": e11_full.get("sqlite_bounded_rewrite", {}).get("fn_elimination_pct_of_rewritable", 0.0),
            "PASS": e11_full.get("verifier_detection", {}).get("unsafe_recall_pct", 0.0) == 100.0
            and e11_full.get("verifier_detection", {}).get("clean_safe_false_block_rate_pct", 100.0) < 5.0
            and e11_full.get("sqlite_bounded_rewrite", {}).get("fn_elimination_pct_of_rewritable", 0.0) >= 80.0,
        },
    }

    (results_dir / "master_plan_gate_audit.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Write SHA-256 manifest of core tracked input/output tables
    # Exclude *_private.json files (e.g., gitignored blind inter-rater answer key)
    manifest_files = sorted(
        [
            p
            for p in [
                *Path("schema").glob("*.json"),
                *Path("mappings").glob("*"),
                *Path("data").glob("canonical_batch_*.jsonl"),
                *results_dir.glob("*.json"),
                *results_dir.glob("*.jsonl"),
            ]
            if p.is_file() and not p.name.endswith("_private.json")
        ]
    )
    lines = [f"{sha256_file(p)}  {p}" for p in manifest_files]
    (results_dir / "manifest_hashes.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(audit_all(Path("results")), indent=2))
