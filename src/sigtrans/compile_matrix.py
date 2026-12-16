"""E1 Compile Matrix across all SigmaHQ rules and pinned backends."""

from __future__ import annotations

import glob
import hashlib
import importlib.metadata
import json
from pathlib import Path
from typing import Any

import yaml
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaBackendError,
    SigmaConditionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaModifierError,
    SigmaTransformationError,
)
from sigma.rule import SigmaRule


def get_pinned_versions() -> dict[str, str]:
    pkgs = [
        "pysigma",
        "pysigma-backend-opensearch",
        "pysigma-backend-elasticsearch",
        "pysigma-backend-splunk",
        "pysigma-backend-sqlite",
    ]
    out: dict[str, str] = {}
    for p in pkgs:
        try:
            out[p] = importlib.metadata.version(p)
        except importlib.metadata.PackageNotFoundError:
            out[p] = "not-installed"
    return out


def classify_error(exc: Exception) -> str:
    if isinstance(exc, SigmaFeatureNotSupportedByBackendError):
        return "UNSUPPORTED_FEATURE"
    if isinstance(exc, SigmaBackendError):
        return "BACKEND_ERROR"
    if isinstance(exc, (SigmaModifierError, SigmaTransformationError, SigmaConditionError)):
        return "RULE_OR_TRANSFORM_ERROR"
    if isinstance(exc, SigmaError):
        return "SIGMA_ERROR"
    return f"EXCEPTION:{type(exc).__name__}"


def extract_rule_features(rule_dict: dict[str, Any]) -> dict[str, Any]:
    det = rule_dict.get("detection", {})
    fields_used: set[str] = set()
    modifiers_used: set[str] = set()
    has_null = False
    has_empty_str = False
    has_wildcard = False
    has_regex = False
    cond = str(det.get("condition", ""))
    has_negation = "not " in cond.lower() or " not" in cond.lower()

    for k, v in det.items():
        if k in ("condition", "timeframe"):
            continue
        items = v if isinstance(v, list) else [v]
        for it in items:
            if isinstance(it, dict):
                for fk, fv in it.items():
                    parts = str(fk).split("|")
                    fields_used.add(parts[0])
                    for m in parts[1:]:
                        modifiers_used.add(m)
                        if m == "re":
                            has_regex = True
                    vals = fv if isinstance(fv, list) else [fv]
                    for x in vals:
                        if x is None:
                            has_null = True
                        elif x == "":
                            has_empty_str = True
                        elif isinstance(x, str) and ("*" in x or "?" in x):
                            has_wildcard = True
            elif isinstance(it, str) and ("*" in it or "?" in it):
                has_wildcard = True

    ls = rule_dict.get("logsource", {}) or {}
    return {
        "product": ls.get("product"),
        "category": ls.get("category"),
        "service": ls.get("service"),
        "fields": sorted(fields_used),
        "modifiers": sorted(modifiers_used),
        "has_null": has_null,
        "has_empty_str": has_empty_str,
        "has_wildcard": has_wildcard,
        "has_regex": has_regex,
        "has_negation": has_negation,
    }


def run_compile_matrix(
    sigma_dir: Path,
    commit_file: Path,
    out_dir: Path,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    commit_hash = commit_file.read_text(encoding="utf-8").strip() if commit_file.exists() else "unknown"

    backends = {
        "opensearch": OpensearchLuceneBackend(),
        "splunk": SplunkBackend(),
        "sqlite": sqliteBackend(),
    }

    rule_paths = sorted(glob.glob(str(sigma_dir / "rules" / "**" / "*.yml"), recursive=True))
    records: list[dict[str, Any]] = []
    summary: dict[str, dict[str, int]] = {b: {} for b in backends}
    correlation_count = 0
    parse_error_count = 0
    unsupported_messages: dict[str, dict[str, int]] = {b: {} for b in backends}

    for p_str in rule_paths:
        p = Path(p_str)
        raw_text = p.read_text(encoding="utf-8", errors="replace")
        rel_path = str(p.relative_to(sigma_dir))
        rule_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

        try:
            docs = list(yaml.safe_load_all(raw_text))
        except Exception as exc:
            parse_error_count += 1
            records.append(
                {
                    "path": rel_path,
                    "rule_sha256": rule_sha,
                    "kind": "yaml_error",
                    "error": str(exc),
                }
            )
            continue

        if len(docs) > 1 or (docs and isinstance(docs[0], dict) and "correlation" in docs[0]):
            correlation_count += 1
            records.append(
                {
                    "path": rel_path,
                    "rule_sha256": rule_sha,
                    "kind": "correlation_out_of_scope",
                }
            )
            continue

        rule_dict = docs[0] if docs else {}
        if not isinstance(rule_dict, dict) or "detection" not in rule_dict:
            parse_error_count += 1
            continue

        try:
            rule = SigmaRule.from_dict(rule_dict)
        except Exception as exc:
            parse_error_count += 1
            records.append(
                {
                    "path": rel_path,
                    "rule_sha256": rule_sha,
                    "kind": "sigma_parse_error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            continue

        feats = extract_rule_features(rule_dict)
        compiled: dict[str, Any] = {}
        for b_name, backend in backends.items():
            try:
                queries = backend.convert_rule(rule)
                status = "OK"
                compiled[b_name] = {"status": status, "queries": queries}
            except Exception as exc:
                status = classify_error(exc)
                msg = str(exc)
                compiled[b_name] = {"status": status, "error": msg}
                if status == "UNSUPPORTED_FEATURE":
                    unsupported_messages[b_name][msg] = unsupported_messages[b_name].get(msg, 0) + 1
            summary[b_name][status] = summary[b_name].get(status, 0) + 1

        records.append(
            {
                "path": rel_path,
                "id": str(rule.id) if rule.id else None,
                "title": rule.title,
                "level": str(rule.level.name) if rule.level else None,
                "rule_sha256": rule_sha,
                "kind": "single_event",
                "features": feats,
                "compiled": compiled,
            }
        )

    matrix_meta = {
        "sigma_commit": commit_hash,
        "versions": get_pinned_versions(),
        "total_yaml_files": len(rule_paths),
        "single_event_rules": sum(1 for r in records if r.get("kind") == "single_event"),
        "correlation_rules_excluded": correlation_count,
        "parse_errors": parse_error_count,
        "backend_summary": summary,
        "top_unsupported_messages": {
            b: sorted(msgs.items(), key=lambda kv: -kv[1])[:15]
            for b, msgs in unsupported_messages.items()
        },
    }

    with (out_dir / "e1_compile_matrix.jsonl").open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    (out_dir / "e1_summary.json").write_text(
        json.dumps(matrix_meta, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return matrix_meta


if __name__ == "__main__":
    meta = run_compile_matrix(
        Path("data/raw_corpus/sigma"),
        Path("data/raw_corpus/sigma_commit.txt"),
        Path("results/e1_compile_matrix"),
    )
    print(json.dumps(meta, indent=2))
