# Documented Engine Quirks (Section 38)

1. **OpenSearch 2.18.0 (`Lucene 9.12.0`):**
   - Raw `keyword` fields are case-sensitive; adding a `lowercase` normalizer fixes 189 case-sensitivity divergences but turns case-sensitive `|re` patterns (without `|i`) case-insensitive.
   - Default `dynamic: true` mappings index strings as analyzed `text` + `.keyword`, stripping hyphens, slashes, and flags (`216/237` activated real rules fail).
   - Lucene `RegExp` treats `\s`, `\d`, `\w` as literal letters `'s'`, `'d'`, `'w'`, rejects `\b`, and matches `\n` under `.` by default.
   - `ip` field mappings reject empty string `""` with HTTP 400 `mapper_parsing_exception` unless `ignore_malformed: true` is set.

2. **Splunk Enterprise 9.4.1 (`INDEXED_EXTRACTIONS=json`):**
   - JSON `null` values satisfy `field=*`, inverting `NOT field=*` and `NOT NOT field=*` filter semantics (`50` FPs on missing-image rules, `3` FNs on `vscode_tunnel`).
   - `| where 'A'='B'` for `|fieldref` is case-sensitive.
   - `| rex field=_raw` depends on serialized JSON escaping.
   - `Field IN ("*a*b*")` exhibits multi-wildcard token-boundary misses when combined with non-alphanumeric prefixes.

3. **SQLite 3.54.1 (`pySigma-backend-sqlite 2.3.0`):**
   - Exact string values without `\` or wildcards compile to binary case-sensitive `col='VAL'`, while values with `\` or wildcards compile to ASCII case-insensitive `LIKE '...' ESCAPE '\'`.
   - Flat tables conflate JSON `null` with `missing` keys.
   - `|cidr` expands to prefix `LIKE` clauses (e.g., `172.16.%`), which can match malformed non-IP strings like `172.16.999.1`.
   - `REGEXP` requires registering a host UDF (e.g., Zircolite Python `re.search`).
