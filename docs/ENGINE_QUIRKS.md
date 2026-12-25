# Documented Engine Quirks (Section 38)

1. **OpenSearch 2.18.0 (`Lucene 9.12.0`):**
   - Raw `keyword` fields are case-sensitive (`1,920` failures); adding a `lowercase` normalizer fixes ASCII case sensitivity (`1,920 -> 0`) but lowercases case-sensitive `|re` patterns (without `|i`, e.g., `invoke_obfuscation`) and breaks `|cased`.
   - Default `dynamic: true` mappings index strings as analyzed `text` + `.keyword`, stripping hyphens, slashes, and flags (`1,837 / 2,091` activated rules fail) and failing to map IP strings as `type: ip`.
   - Lucene `RegExp` in OpenSearch `2.18.0` (`Lucene 9.12.0`) supports `\s`, `\d`, `\w` on `keyword` fields, rejects `\b`, matches `\n` under `.` by default, and enforces a determinization work limit (`max_determinized_states`, default `10,000` effort — silently degrading to `MatchNoDocsQuery` in `query_string`). Wrapping patterns in `/.*(...).*/` amplifies determinization work past `1,000,000` effort on `posh_ps_copy_item_system_directory` and `wsass`.
   - `ip` field mappings natively evaluate `pySigma` `query_string` CIDR literals (`DestinationIp:172.16.0.0\/12` and IPv6 `\:\:1\/128`), and require `ignore_malformed: true` to ingest empty/placeholder or malformed IP strings (`"-"`, `"172.16.999.1"`).

2. **Splunk Enterprise 9.4.1 (`INDEXED_EXTRACTIONS=json`):**
   - JSON `null` values satisfy `field=*`, inverting `NOT field=*` and `NOT NOT field=*` filter semantics (`3` real divergences: `vscode_tunnel_execution`, `vscode_tunnel_renamed_execution`, `whoami_parent_anomaly`).
   - `| where 'A'='B'` for `|fieldref` is case-sensitive.
   - `| rex field=_raw` and `| regex` backslash escaping depend on serialized JSON escaping (`5` real divergences).
   - `Field IN ("*a*b*")` and bare keywords exhibit major-breaker token-boundary misses (`12` real divergences), `| rex`/`| regex` `.` excludes `\n` (`5`), and base folding is ASCII-only (`2`).

3. **SQLite 3.54.1 (`pySigma-backend-sqlite 2.3.0`):**
   - Exact string values without `\` or wildcards compile to binary case-sensitive `col='VAL'` (`604` real divergences when `collate_nocase=False`), while values with `\` or wildcards compile to ASCII case-insensitive `LIKE '...' ESCAPE '\'`.
   - EVTX-structured Zircolite (`v4.11.0`) mitigates `639/641` SQLite divergences via dynamic `TEXT COLLATE NOCASE` columns and string booleans, leaving `2` non-ASCII Unicode rules (`remote_desktop_group`, `child_process_as_system_`).
   - Flat tables conflate JSON `null` with `missing` keys.
   - `|cidr` expands to prefix `LIKE` clauses (e.g., `172.16.%`), which can match malformed non-IP strings like `172.16.999.1`.
   - `REGEXP` requires registering a host UDF (e.g., Zircolite Python `re.search`).
