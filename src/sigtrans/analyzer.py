"""Differential Comparator, Divergence Taxonomy, and Gate 1 Summary (E2, E4-E7)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _load_map(path: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            out[rec["rule_key"]] = rec
    return out


def _load_logsource_map(sigma_root: Path, rule_keys: list[str]) -> dict[str, dict[str, str | None]]:
    import yaml

    out: dict[str, dict[str, str | None]] = {}
    for rkey in rule_keys:
        p = sigma_root / rkey
        if not p.exists():
            continue
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace")) or {}
        except Exception:
            doc = {}
        ls = doc.get("logsource") or {}
        out[rkey] = {
            "product": ls.get("product"),
            "category": ls.get("category"),
            "service": ls.get("service"),
        }
    return out


def _valid_events_for_logsource(
    ls: dict[str, str | None] | None,
    event_sources: dict[str, dict[str, Any]],
) -> set[str]:
    """Return subset of E9 canonical event IDs matching a Sigma rule logsource."""
    if not ls:
        return set(event_sources.keys())
    prod = ls.get("product")
    cat = ls.get("category")
    svc = ls.get("service")

    valid: set[str] = set()
    for eid, meta in event_sources.items():
        e_prod = meta.get("product")
        if prod and e_prod != prod:
            continue
        if e_prod == "windows":
            ev_id = meta.get("EventID")
            prov = meta.get("Provider_Name") or ""
            if svc == "sysmon" and "Sysmon" not in prov:
                continue
            if svc == "security" and "Security-Auditing" not in prov:
                continue
            if svc == "powershell" and "PowerShell" not in prov:
                continue
            if svc == "system" and ev_id is not None:
                continue
            if cat == "process_creation" and ev_id not in (1, 4688):
                continue
            if cat == "network_connection" and ev_id != 3:
                continue
            if cat == "image_load" and ev_id != 7:
                continue
            if cat == "create_remote_thread" and ev_id != 8:
                continue
            if cat == "process_access" and ev_id != 10:
                continue
            if cat == "file_event" and ev_id != 11:
                continue
            if cat == "file_delete" and ev_id != 23:
                continue
            if cat in ("registry_set", "registry_add", "registry_delete", "registry_event") and ev_id not in (12, 13, 14):
                continue
            if cat == "pipe_created" and ev_id not in (17, 18):
                continue
            if cat == "wmi_event" and ev_id not in (19, 20, 21):
                continue
            if cat == "dns_query" and ev_id != 22:
                continue
            if cat == "ps_script" and ev_id != 4104:
                continue
            if cat == "ps_module" and ev_id != 4103:
                continue
            if cat and cat not in (
                "process_creation",
                "network_connection",
                "image_load",
                "create_remote_thread",
                "process_access",
                "file_event",
                "file_delete",
                "registry_set",
                "registry_add",
                "registry_delete",
                "registry_event",
                "pipe_created",
                "wmi_event",
                "dns_query",
                "ps_script",
                "ps_module",
            ):
                continue
            if not prod and not cat and not svc:
                pass
        elif e_prod == "linux":
            stream = meta.get("stream")
            ev_id = meta.get("EventID")
            rec_type = meta.get("type")
            if svc == "auditd" and stream != "lnx_auditd":
                continue
            if svc and svc not in ("auditd",) and stream != "lnx_sysmon":
                continue
            if cat == "process_creation":
                if not ((stream == "lnx_sysmon" and ev_id == 1) or (stream == "lnx_auditd" and rec_type in ("EXECVE", "SYSCALL"))):
                    continue
            elif cat == "network_connection" and not (stream == "lnx_sysmon" and ev_id == 3):
                continue
            elif cat == "file_event" and not (stream == "lnx_sysmon" and ev_id == 11):
                continue
            elif cat == "file_delete" and not (stream == "lnx_sysmon" and ev_id == 23):
                continue
            elif cat and cat not in ("process_creation", "network_connection", "file_event", "file_delete"):
                continue
        valid.add(eid)
    return valid


def classify_divergence(
    engine: str,
    rule_rec: dict[str, Any],
    oracle_rec: dict[str, Any],
    engine_rec: dict[str, Any],
    fn_ids: list[str],
    fp_ids: list[str],
    events_by_id: dict[str, dict[str, Any]],
    *,
    opensearch_ci_rec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a rule/engine divergence into primary (A/B/C) and grounded secondary classes."""
    strata = set(rule_rec.get("strata", []))
    q = str(engine_rec.get("compiled_query", ""))
    reasons = oracle_rec.get("reasons_sample", {})
    sample_id = (fn_ids or fp_ids)[0]
    ev = events_by_id.get(sample_id, {})
    ev_reasons = set(reasons.get(sample_id, []))

    import re as _re

    secondary = "other_semantic"
    root_cause = "Class B"

    # Differential mapping/normalizer control attribution vs OpenSearch CI baseline:
    # open_strict disables ONLY lowercase_norm; open_default enables dynamic standard text analyzer.
    if engine in ("opensearch_strict", "opensearch_default") and opensearch_ci_rec is not None:
        o_set = set(oracle_rec.get("matched_ids", []))
        ci_set = set(opensearch_ci_rec.get("matched_ids", [])) if opensearch_ci_rec.get("exec_status") == "OK" else set()
        if sample_id not in (o_set ^ ci_set):
            if engine == "opensearch_strict":
                return {
                    "primary_root_cause": "Class B",
                    "secondary_class": "case_sensitivity",
                    "sample_event_id": sample_id,
                    "oracle_reasons": sorted(ev_reasons),
                }
            # OpenSearch default dynamic: either standard analyzer tokenization or case/date/field interaction
            analyzed_fields = ("CommandLine", "ParentCommandLine", "ScriptBlockText", "Description", "c_uri")
            if any(f in q for f in analyzed_fields) or not _re.search(r"\b[A-Za-z0-9_.]+:", q):
                return {
                    "primary_root_cause": "Class B",
                    "secondary_class": "analyzer_tokenization",
                    "sample_event_id": sample_id,
                    "oracle_reasons": sorted(ev_reasons),
                }
            return {
                "primary_root_cause": "Class B",
                "secondary_class": "case_sensitivity",
                "sample_event_id": sample_id,
                "oracle_reasons": sorted(ev_reasons),
            }

    has_regex_query = bool(_re.search(r"\bREGEXP\b|\|\s*regex\b|\|\s*rex\b|/\.\*", q))
    has_sqlite_case_eq = (engine == "sqlite") and bool(_re.search(r"\b[A-Za-z0-9_]+='[^']*'", q))

    if "regex_word_boundary" in strata or ("\\b" in q and engine in ("opensearch_ci", "opensearch_strict", "opensearch_default")):
        secondary = "regex_dialect"
        root_cause = "Class B"
    elif engine == "sqlite" and _re.search(r"\bInitiated='(?:true|false)'", q, _re.IGNORECASE):
        secondary = "bool_string_coercion"
        root_cause = "Class C"
    elif "cidr" in strata or "cidr" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "cidr_ip"
        if engine in ("sqlite", "opensearch_ci", "opensearch_strict", "opensearch_default"):
            root_cause = "Class A"
        else:
            root_cause = "Class B"
    elif "fieldref" in strata or "fieldref" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "field_reference"
        root_cause = "Class B"
    elif "array_null" in strata or any(isinstance(v, list) for k, v in ev.items() if k not in ("event_id", "event_ts")):
        secondary = "array_semantics"
        root_cause = "Class B" if engine == "sqlite" else "Class C"
    elif has_sqlite_case_eq:
        secondary = "case_sensitivity"
        root_cause = "Class A"
    elif engine == "splunk" and ("| rex field=_raw" in q or "| regex " in q):
        secondary = "escaping_backslash" if "\\\\" in q else "regex_dialect"
        root_cause = "Class A" if ("\\*" in q or "\\\\" in q) else "Class B"
    elif "regex" in strata or has_regex_query:
        secondary = "regex_dialect"
        if engine in ("opensearch_ci", "opensearch_strict", "opensearch_default"):
            if fp_ids and not fn_ids:
                # Case-sensitive regex vs lowercase normalizer FP on single keyword field (Lemma 3)
                root_cause = "Class B"
            elif bool(_re.search(r"\{[0-9]+,\s*(?:[2-9][0-9]|[1-9][0-9]{2,})\}|\\d\{2,10\}", q)):
                # pySigma /.*(...).*/ wrapping pushes bounded quantifiers past determinization cap -> MatchNoDocsQuery
                root_cause = "Class A"
            else:
                root_cause = "Class B"
        elif engine == "splunk" and any("\n" in str(v) for v in ev.values() if isinstance(v, str)):
            root_cause = "Class B"
        else:
            root_cause = "Class A"
    elif "unicode_casefold" in strata or any(any(ord(ch) > 127 and ch.lower() != ch.upper() for ch in str(v)) for v in ev.values() if isinstance(v, str)):
        secondary = "case_unicode"
        root_cause = "Class B"
    elif (
        ("NOT " in q and "=*" in q and engine == "splunk")
        or bool(ev_reasons & {"MISSING_FIELD", "NULL_VALUE", "EMPTY_STRING"})
        or ("null" in strata and engine == "splunk")
    ):
        secondary = "null_missing_empty_negation"
        if engine == "splunk":
            root_cause = "Class A"
        elif engine in ("sqlite", "opensearch_ci"):
            root_cause = "Class C"
        else:
            root_cause = "Class B"
    elif engine == "splunk" and (
        (" IN (" in q and "*-" in q)
        or _re.search(r'^search index=sigtrans sourcetype="sigtrans:canonical"\s+\(', q)
    ):
        secondary = "wildcard_token_boundary"
        root_cause = "Class B"
    elif engine in ("opensearch_ci", "opensearch_strict", "opensearch_default") and "query_string" in q and not _re.search(r"\b[A-Za-z0-9_]+:", q.split("query_string", 1)[-1]):
        secondary = "wildcard_token_boundary"
        root_cause = "Class B"
    elif any("\n" in str(v) for v in ev.values() if isinstance(v, str)) or "wildcard_newline_dotall" in strata:
        secondary = "wildcard_newline"
        root_cause = "Class B"
    elif "case_sensitive_modifier" in strata or "cased" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "case_sensitivity"
        root_cause = "Class B"
    elif "windash" in strata or "windash" in str(rule_rec.get("features", {}).get("modifiers", [])):
        secondary = "modifier_composition"
        root_cause = "Class A"
    elif "\\\\" in q and ("LIKE" in q or "ESCAPE" in q or "regex" in q.lower()):
        secondary = "escaping_backslash"
        root_cause = "Class A"
    elif "negation" in strata or "NOT" in q.upper():
        secondary = "negation_three_valued"
        root_cause = "Class B"

    return {
        "primary_root_cause": root_cause,
        "secondary_class": secondary,
        "sample_event_id": sample_id,
        "oracle_reasons": sorted(ev_reasons),
    }


def analyze_all(
    results_dir: Path,
    batch_path: Path,
    *,
    suffix: str = "",
    e9_sources_path: Path | None = None,
) -> dict[str, Any]:
    events_by_id = {
        ev["event_id"]: ev
        for ev in (json.loads(l) for l in batch_path.read_text(encoding="utf-8").splitlines() if l.strip())
    }
    oracle = _load_map(results_dir / f"raw_oracle{suffix}.jsonl")
    engines = {
        name: _load_map(results_dir / f"raw_{name}{suffix}.jsonl")
        for name in ("sqlite", "opensearch_ci", "opensearch_strict", "opensearch_default", "splunk")
        if (results_dir / f"raw_{name}{suffix}.jsonl").exists()
    }
    os_ci_map = engines.get("opensearch_ci", {})

    event_sources: dict[str, dict[str, Any]] | None = None
    logsource_map: dict[str, dict[str, str | None]] = {}
    if suffix == "_e9":
        src_p = e9_sources_path or (batch_path.parent / "e9_event_sources.json")
        if src_p.exists():
            event_sources = json.loads(src_p.read_text(encoding="utf-8"))
            logsource_map = _load_logsource_map(Path("data/raw_corpus/sigma"), list(oracle.keys()))

    divergences: list[dict[str, Any]] = []
    real_rule_divergent_set: set[str] = set()
    real_pairs = 0
    probe_pairs = 0
    classes_seen_real: set[str] = set()
    classes_seen_all: set[str] = set()
    per_engine_counts: dict[str, dict[str, int]] = {}
    rules_applicable_ls = 0

    if event_sources is not None:
        valid_by_rule = {
            rkey: _valid_events_for_logsource(logsource_map.get(rkey), event_sources)
            for rkey, o_rec in oracle.items()
            if o_rec.get("source") == "real_sigmahq"
        }
        rules_applicable_ls = sum(1 for v in valid_by_rule.values() if v)
    else:
        valid_by_rule = {}

    for eng_name, eng_map in engines.items():
        real_div = 0
        real_fn = 0
        real_fp = 0
        real_err = 0
        real_activated = 0
        probe_div = 0

        for rkey, o_rec in oracle.items():
            e_rec = eng_map.get(rkey)
            if not e_rec:
                continue
            if o_rec.get("exec_status") != "OK":
                continue

            is_real = o_rec.get("source") == "real_sigmahq"
            if is_real and event_sources is not None:
                valid_eids = valid_by_rule.get(rkey, set())
                if not valid_eids:
                    continue
            else:
                valid_eids = None

            if e_rec.get("compile_status") != "OK":
                continue
            if e_rec.get("exec_status") != "OK":
                if is_real:
                    real_err += 1
                continue

            o_set = set(o_rec["matched_ids"])
            e_set = set(e_rec["matched_ids"])
            if valid_eids is not None:
                o_set &= valid_eids
                e_set &= valid_eids

            if is_real and o_set:
                real_activated += 1

            fn_ids = sorted(o_set - e_set)
            fp_ids = sorted(e_set - o_set)
            if not fn_ids and not fp_ids:
                continue

            cls_info = classify_divergence(
                eng_name,
                o_rec,
                o_rec,
                e_rec,
                fn_ids,
                fp_ids,
                events_by_id,
                opensearch_ci_rec=os_ci_map.get(rkey),
            )
            rec = {
                "engine": eng_name,
                "rule_key": rkey,
                "title": o_rec.get("title"),
                "source": o_rec.get("source"),
                "strata": o_rec.get("strata", []),
                "fn_count": len(fn_ids),
                "fp_count": len(fp_ids),
                "fn_ids": fn_ids[:10],
                "fp_ids": fp_ids[:10],
                "compiled_query": e_rec.get("compiled_query"),
                **cls_info,
            }
            divergences.append(rec)
            classes_seen_all.add(cls_info["secondary_class"])

            # Always record per-engine counts; only count strict baselines in gate1_strict_mapping_only
            if is_real:
                real_div += 1
                if fn_ids:
                    real_fn += 1
                if fp_ids:
                    real_fp += 1
                if eng_name not in ("opensearch_default", "opensearch_strict"):
                    real_rule_divergent_set.add(rkey)
                    real_pairs += 1
                    classes_seen_real.add(cls_info["secondary_class"])
            else:
                probe_div += 1
                if eng_name not in ("opensearch_default", "opensearch_strict"):
                    probe_pairs += 1

        per_engine_counts[eng_name] = {
            "real_rules_activated_in_oracle": real_activated,
            "real_rules_divergent": real_div,
            "real_rules_with_fn": real_fn,
            "real_rules_with_fp": real_fp,
            "real_exec_errors": real_err,
            "probe_divergent": probe_div,
        }

    summary = {
        "logsource_filtered": bool(event_sources is not None),
        "logsource_applicable_real_rules": rules_applicable_ls if event_sources is not None else len([r for r in oracle.values() if r.get("source") == "real_sigmahq"]),
        "gate1_strict_mapping_only": {
            "affected_real_rules_unique": len(real_rule_divergent_set),
            "affected_real_rule_backend_pairs": real_pairs,
            "divergence_classes_real": sorted(classes_seen_real),
            "divergence_classes_all": sorted(classes_seen_all),
            "probe_divergent_pairs": probe_pairs,
        },
        "per_engine": per_engine_counts,
    }

    (results_dir / f"differential_divergences{suffix}.jsonl").write_text(
        "\n".join(json.dumps(d, ensure_ascii=False) for d in divergences) + "\n",
        encoding="utf-8",
    )
    (results_dir / f"differential_summary{suffix}.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--batch", default="data/canonical_batch_v2.jsonl")
    p.add_argument("--suffix", default="")
    a = p.parse_args()
    print(json.dumps(analyze_all(Path("results"), Path(a.batch), suffix=a.suffix), indent=2))
