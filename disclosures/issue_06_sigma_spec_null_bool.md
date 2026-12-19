# Issue Draft DISC-06: Sigma Specification Ambiguities on `null` vs `missing` vs `""` vs `[]` and Boolean Coercion

- **Target:** `SigmaHQ/sigma-specification`
- **Severity:** Medium (Cross-engine divergence across OpenSearch, Splunk, and SQLite)
- **Root Cause:** Class C (Specification Ambiguity)

## Summary
1. `Field: null` vs `Field|exists: false` vs `not filter`: OpenSearch `_exists_` treats `""` as existing and `[]` as non-existing; Splunk JSON extraction treats `"Field": null` as matching `Field=*`; SQLite fixed-column tables conflate missing keys with SQL `NULL`.
2. Boolean-as-string authoring (`Initiated: 'true'` / `'false'` across 43 SigmaHQ network rules) causes **35** silent mismatches on SQLite `INTEGER` boolean columns and **39** hard runtime `Conversion Error: Could not convert string 'true'/'false' to INT32` failures when replayed on stricter SQL engines like DuckDB (`2.0.1`).

## Recommendation
Add a normative conformance test suite to the Sigma specification distinguishing `MISSING`, `NULL`, `EMPTY_STRING`, `EMPTY_ARRAY`, and typed boolean coercion rules.
