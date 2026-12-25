"""E1 AST signatures, unsupported feature matrix, and Section 13 support matrix."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.oracle import _ast_signature


def build_e1_ast_and_unsupported(
    matrix_jsonl: Path,
    sigma_root: Path,
    out_dir: Path,
) -> dict[str, Any]:
    ast_out = out_dir / "e1_ast_signatures.jsonl"
    unsupp_rows: list[dict[str, Any]] = []

    with matrix_jsonl.open(encoding="utf-8") as fin, ast_out.open("w", encoding="utf-8") as fout:
        for line in fin:
            rec = json.loads(line)
            if rec.get("kind") != "single_event":
                continue
            yml = (sigma_root / rec["path"]).read_text(encoding="utf-8", errors="replace")
            rule = SigmaRule.from_yaml(yml)
            ast = rule.detection.parsed_condition[0].parsed
            sig = _ast_signature(ast)
            ast_hash = hashlib.sha256(sig.encode("utf-8")).hexdigest()
            fout.write(
                json.dumps(
                    {
                        "path": rec["path"],
                        "rule_sha256": rec["rule_sha256"],
                        "ast_hash": ast_hash,
                        "ast_signature": sig[:500],
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            for bname, cinfo in rec["compiled"].items():
                if cinfo.get("status") != "OK":
                    msg = cinfo.get("error", "")
                    if "field reference" in msg.lower() or "fieldref" in msg.lower():
                        cat = "documented_limitation_fieldref"
                    elif "fulltext_field" in msg:
                        cat = "config_limitation_fulltext_keyword"
                    elif "\\b" in msg or "\\n" in msg or "Regular expression" in msg:
                        cat = "engine_limitation_lucene_regex"
                    else:
                        cat = "other_unsupported"
                    unsupp_rows.append(
                        {
                            "path": rec["path"],
                            "backend": bname,
                            "status": cinfo["status"],
                            "category": cat,
                            "error": msg,
                        }
                    )

    (out_dir / "e1_unsupported_matrix.json").write_text(
        json.dumps(unsupp_rows, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return {"ast_dumped": sum(1 for _ in ast_out.open()), "unsupported_entries": len(unsupp_rows)}


def build_support_matrix(out_json: Path, out_md: Path) -> None:
    """Build Section 13 feature coverage matrix (intended, oracle, backends, engines, evidence)."""
    matrix = [
        {
            "construct": "keyword_rules",
            "intended_semantics": "Case-insensitive substring/wildcard match across event fields",
            "oracle": "Supported (KEYWORD_MATCH over all non-null scalars)",
            "opensearch": "Query_string unfielded search (requires keyword/text index)",
            "splunk": "Base search terms + | rex field=_raw for escaped wildcards",
            "sqlite": "UNSUPPORTED without fulltext_field (86 rules rejected)",
            "evidence": "results/e1_compile_matrix/e1_unsupported_matrix.json",
        },
        {
            "construct": "field_equality_default_case",
            "intended_semantics": "Case-insensitive full-string equality (Unicode casefold)",
            "oracle": "Supported (casefold)",
            "opensearch": "Requires lowercase_norm on keyword; otherwise case-sensitive (1,920 rules fail)",
            "splunk": "Case-insensitive in search base; case-sensitive in | where",
            "sqlite": "DEFECT: '=' is case-sensitive when no backslash/wildcard (604 rules fail)",
            "evidence": "results/differential_divergences.jsonl (DISC-01)",
        },
        {
            "construct": "cased_modifier",
            "intended_semantics": "Exact case-sensitive string match",
            "oracle": "Supported (SigmaCasedString)",
            "opensearch": "Broken by lowercase_norm; unsupported in query_string natively",
            "splunk": "Unsupported by SplunkBackend (raises SigmaFeatureNotSupportedByBackendError)",
            "sqlite": "Unsupported by sqliteBackend (raises SigmaFeatureNotSupportedByBackendError)",
            "evidence": "tests/test_oracle_conformance.py + E1 check",
        },
        {
            "construct": "string_modifiers_contains_starts_ends",
            "intended_semantics": "Substring/prefix/suffix match preserving punctuation, slashes, newlines",
            "oracle": "Supported (re.DOTALL)",
            "opensearch": "Faithful on keyword+CI; 91.1% fail under default dynamic text analyzer",
            "splunk": "Faithful except multi-wildcard IN(...) token-boundary edge case",
            "sqlite": "LIKE '...' ESCAPE '\\' (ASCII case-insensitive)",
            "evidence": "results/differential_summary.json",
        },
        {
            "construct": "wildcards_star_qmark",
            "intended_semantics": "Match zero-or-more (*) or one (?) chars including newlines",
            "oracle": "Supported (re.DOTALL)",
            "opensearch": "Lucene wildcard matches across \\n in keyword; fails on analyzed text",
            "splunk": "Base wildcard matches across \\n",
            "sqlite": "LIKE '%'/'_' matches across \\n",
            "evidence": "results/minimized_witnesses_*.jsonl",
        },
        {
            "construct": "regex_re_and_flags",
            "intended_semantics": "PCRE/Python regex search; case-sensitive default unless |i; '.' excludes \\n unless |s",
            "oracle": "Supported (Python re with timeout)",
            "opensearch": "DEFECT/LIMITATION: \\b errors; \\s/\\d/\\w work on keyword; wrapped /.*(...).*/ hits determinization cap (MatchNoDocsQuery); '.' matches \\n; lowercase_norm breaks CS |re",
            "splunk": "| regex / | rex; backslash escaping differences on Windows paths & _raw",
            "sqlite": "REGEXP UDF (requires host registration like Zircolite)",
            "evidence": "DISC-02, DISC-05, E6 suite",
        },
        {
            "construct": "null_missing_empty_array",
            "intended_semantics": "null matches MISSING or NULL; rejects '' and []; exists:true requires non-null present",
            "oracle": "Supported (5 explicit states)",
            "opensearch": "_exists_ returns true for '', false for []",
            "splunk": "DEFECT: JSON null matches field=*, breaking NOT field=* and NOT NOT field=*",
            "sqlite": "Conflates MISSING and NULL in flat table; array stored as JSON string",
            "evidence": "DISC-04, DISC-06, E4 suite",
        },
        {
            "construct": "negation_not_and_filter",
            "intended_semantics": "Classical 2-valued NOT: missing filter field does not suppress alert",
            "oracle": "Supported (2-valued NOT)",
            "opensearch": "NOT field:val matches missing fields",
            "splunk": "NOT field=val matches missing fields, EXCEPT when filter uses null",
            "sqlite": "Uses NOT COALESCE((...), 0); safe when COALESCE present, unsafe without",
            "evidence": "E4 suite",
        },
        {
            "construct": "cidr_ip_matching",
            "intended_semantics": "IPv4/IPv6 CIDR subnet membership",
            "oracle": "Supported (ipaddress module)",
            "opensearch": "Native CIDR query_string support when mapped as type: ip (with ignore_malformed: true); fails on dynamic text/keyword fields",
            "splunk": "Native CIDR string match in search",
            "sqlite": "Prefix LIKE expansion; vulnerable to non-octet & malformed IP strings",
            "evidence": "DISC-03, E7 suite",
        },
        {
            "construct": "numeric_comparisons_and_bool",
            "intended_semantics": "gt/gte/lt/lte numeric comparisons; explicit bool-string coercion for 'true'/'false'",
            "oracle": "Supported (rejects bool in numeric cmp; BOOL_STRING_COERCION for 'true'/'false')",
            "opensearch": "Range queries on long/integer; boolean matches 'true'",
            "splunk": "Numeric comparisons + JSON boolean match",
            "sqlite": "Numeric comparisons work; Initiated='true' fails on 1/0 integer column",
            "evidence": "docs/E3_DISAGREEMENT_LOG.md",
        },
        {
            "construct": "windash_and_modifier_chains",
            "intended_semantics": "Expands '-' to '-', '/', en-dash, em-dash, horizontal bar before contains/all",
            "oracle": "Supported (SigmaExpansion OR-group)",
            "opensearch": "Faithful under keyword+CI",
            "splunk": "Faithful in base search; check IN() combinations",
            "sqlite": "Faithful via LIKE OR-group",
            "evidence": "E7 suite",
        },
        {
            "construct": "fieldref_cross_field",
            "intended_semantics": "Case-insensitive comparison between two event fields",
            "oracle": "Supported",
            "opensearch": "UNSUPPORTED (5 rules rejected)",
            "splunk": "| where 'A'='B' (case-sensitive; ORing unsupported in 4 rules)",
            "sqlite": "Supported via column comparison (case-sensitive '=')",
            "evidence": "E1 unsupported matrix + probe_e7_fieldref",
        },
        {
            "construct": "base64_and_base64offset",
            "intended_semantics": "ASCII/UTF-16 base64 offset expansion",
            "oracle": "Evaluated via pySigma SigmaExpansion when present; excluded from primary prevalence claims per E7",
            "opensearch": "Expands to OR literals",
            "splunk": "Expands to OR literals",
            "sqlite": "Expands to LIKE OR literals",
            "evidence": "Section 24 E7 scope decision",
        },
        {
            "construct": "correlation_and_time_windows",
            "intended_semantics": "Multi-event temporal windows / sequences",
            "oracle": "OUT OF SCOPE (E8 strictly excluded; 0 correlation rules in corpus commit)",
            "opensearch": "N/A",
            "splunk": "N/A",
            "sqlite": "N/A",
            "evidence": "Section 25 E8 exclusion + E1 summary",
        },
    ]
    out_json.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    lines = [
        "# Sigma Feature Coverage & Support Matrix (Section 13)\n",
        "| Construct | Intended Semantics | Oracle | OpenSearch | Splunk | SQLite | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in matrix:
        lines.append(
            f"| `{row['construct']}` | {row['intended_semantics']} | {row['oracle']} | "
            f"{row['opensearch']} | {row['splunk']} | {row['sqlite']} | `{row['evidence']}` |"
        )
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    res = build_e1_ast_and_unsupported(
        Path("results/e1_compile_matrix/e1_compile_matrix.jsonl"),
        Path("data/raw_corpus/sigma"),
        Path("results/e1_compile_matrix"),
    )
    build_support_matrix(Path("results/support_matrix.json"), Path("docs/SUPPORT_MATRIX.md"))
    print(json.dumps(res, indent=2))
