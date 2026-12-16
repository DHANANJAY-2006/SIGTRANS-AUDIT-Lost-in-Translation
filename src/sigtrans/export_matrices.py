"""Export structured E5 Tokenization/Backslash Matrix and E6 Regex Dialect Matrix."""

from __future__ import annotations

import json
from pathlib import Path


def main() -> None:
    diff_full = json.loads(Path("results/differential_summary_full.json").read_text())
    divs_full = [
        json.loads(l)
        for l in Path("results/differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip()
    ]

    e5_matrix = {
        "schema_version": "1.0.0",
        "analyzer_settings": {
            "opensearch_ci": "strict keyword + lowercase_norm (no tokenization)",
            "opensearch_strict": "strict keyword without normalizer (case-sensitive)",
            "opensearch_default": "dynamic: true (standard analyzer text + .keyword; backend targets un-suffixed text)",
            "splunk": "INDEXED_EXTRACTIONS=json, default segment/lispy tokenizer",
            "sqlite": "TEXT column, = (binary case-sensitive) vs LIKE ESCAPE '\\' (ASCII case-insensitive)",
        },
        "prevalence_2393_rule_corpus": {
            "sqlite_case_sensitivity_real_rules": sum(
                1 for d in divs_full if d["engine"] == "sqlite" and d["source"] == "real_sigmahq" and d["secondary_class"] == "case_sensitivity"
            ),
            "opensearch_strict_no_normalizer_real_rules": diff_full["per_engine"]["opensearch_strict"]["real_rules_divergent"],
            "opensearch_default_dynamic_real_rules": diff_full["per_engine"]["opensearch_default"]["real_rules_divergent"],
            "splunk_wildcard_token_boundary_real_rules": sum(
                1 for d in divs_full if d["engine"] == "splunk" and d["source"] == "real_sigmahq" and d["secondary_class"] == "wildcard_token_boundary"
            ),
            "splunk_keyword_escaping_real_rules": sum(
                1 for d in divs_full if d["engine"] == "splunk" and d["source"] == "real_sigmahq" and d["secondary_class"] == "escaping_backslash"
            ),
        },
        "slash_backslash_and_boundary_probes": [
            d for d in divs_full if d["source"] == "probe" and ("E5" in d.get("strata", []) or d["secondary_class"] in ("case_unicode", "wildcard_newline", "escaping_backslash"))
        ],
    }
    Path("results/e5_tokenization_matrix.json").write_text(json.dumps(e5_matrix, indent=2), encoding="utf-8")

    e6_matrix = {
        "dialects": {
            "oracle": "Python re + pySigma RE2 compile validation; unanchored search; case-sensitive unless |i; '.' excludes \\n unless |s",
            "opensearch_lucene": "Lucene 9.12 RegExp automaton; \\b rejected at compile; \\s/\\d/\\w treated as literal chars; '.' matches \\n; lowercase_norm breaks case",
            "splunk_pcre": "| regex / | rex PCRE; '.' excludes \\n unless (?s); backslash escaping in | rex field=_raw",
            "sqlite_udf": "Host-registered REGEXP UDF (Python re.search); requires runtime registration (Zircolite convention)",
        },
        "real_regex_divergences": [
            {
                "engine": d["engine"],
                "rule_key": d["rule_key"],
                "root_cause": d["primary_root_cause"],
                "fn": d["fn_count"],
                "fp": d["fp_count"],
            }
            for d in divs_full
            if d["source"] == "real_sigmahq" and d["secondary_class"] == "regex_dialect"
        ],
        "probe_regex_divergences": [
            {
                "engine": d["engine"],
                "probe_id": d["rule_key"],
                "fn": d["fn_count"],
                "fp": d["fp_count"],
            }
            for d in divs_full
            if d["source"] == "probe" and "E6" in d.get("strata", [])
        ],
    }
    Path("results/e6_regex_dialect_matrix.json").write_text(json.dumps(e6_matrix, indent=2), encoding="utf-8")
    print("Exported e5_tokenization_matrix.json and e6_regex_dialect_matrix.json")


if __name__ == "__main__":
    main()
