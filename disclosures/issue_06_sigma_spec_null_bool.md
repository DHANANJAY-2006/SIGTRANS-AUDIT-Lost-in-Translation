# Issue Draft DISC-06: Sigma Specification Ambiguities on `null` vs `missing` vs `""` vs `[]` and Boolean Coercion

- **Target:** `SigmaHQ/sigma-specification`
- **Severity:** Medium (Cross-engine divergence across OpenSearch, Splunk, and SQLite)
- **Root Cause:** Class C (Specification Ambiguity)

## Summary
1. `Field: null` vs `Field|exists: false` vs `not filter`: OpenSearch `_exists_` treats `""` as existing and `[]` as non-existing; Splunk JSON extraction treats `"Field": null` as matching `Field=*`; SQLite fixed-column tables conflate missing keys with SQL `NULL`.
2. Boolean-as-string authoring (`Initiated: 'true'` across 43 SigmaHQ network rules) fails on strict typed SQLite `INTEGER` boolean columns unless coerced.

## Recommendation
Add a normative conformance test suite to the Sigma specification distinguishing `MISSING`, `NULL`, `EMPTY_STRING`, `EMPTY_ARRAY`, and typed boolean coercion rules.
