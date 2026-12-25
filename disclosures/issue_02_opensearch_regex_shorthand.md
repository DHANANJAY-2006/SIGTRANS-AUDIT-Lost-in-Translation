# Issue DISC-02: `pySigma-backend-opensearch` `/.*(...).*/` wrapping + Lucene determinization limit & normalizer conflict

- **Target:** `SigmaHQ/pySigma-backend-opensearch` (verified across `v1.0.4`, `v2.1.0`, and latest `v2.2.0`) / `SigmaHQ/pySigma-backend-elasticsearch` (`v2.2.1` — 100% identical Lucene DSL across all 3,152 compiled SigmaHQ rules)
- **Severity:** High (Silent False Negatives via `MatchNoDocsQuery` and False Positives via `lowercase` normalizer)
- **Root Cause:** Class A / B (`pySigma` `/.*(...).*/` wrapping amplifies Lucene's configurable determinization work limit past `1,000,000` effort; `lowercase` normalizers break case-sensitive `|re` literals; note that `\s`, `\d`, `\w` work cleanly on `keyword` fields in Lucene `9.12.0`)

## Minimal Reproducers
Real SigmaHQ rules: `posh_ps_copy_item_system_directory.yml`, `proc_creation_win_hktl_wsass.yml`, and `proc_creation_win_hktl_invoke_obfuscation_obfuscated_iex_commandline.yml`.
```yaml
detection:
  sel:
    ScriptBlockText|re: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\Windows\\(System32|SysWOW64)'
  condition: sel
```
Compiled OpenSearch Lucene query:
```
ScriptBlockText:/.*((Copy-Item|cpi) .{2,128} -Destination .{1,32}\\Windows\\(System32|SysWOW64)).*/
```
- **Observed behavior (OpenSearch `2.18.0` / `Lucene 9.12.0`):**
  1. **Shorthand check:** `\s`, `\d`, and `\w` work on `keyword` mappings (`rack[\s*\d{1,3}\s*]` matches `rack[7]` and `rack[ 12 ]`), failing only on `standard`-analyzed `text` fields where delimiters are tokenized away.
  2. **Determinization work limit (`max_determinized_states`, default `10,000` effort):** Unwrapped patterns for `Copy-Item .{2,128}` and `wsass` fail at `10,000` and `50,000` effort and succeed at `max_determinized_states = 200,000`. However, `pySigma`'s `/.*(...).*/` wrapping amplifies determinization effort past `1,000,000`, so compiled `query_string` queries still degrade silently to `MatchNoDocsQuery` (`HTTP 200`, `0` hits) even at `max_determinized_states = 1,000,000`.
  3. **Lowercase normalizer conflict:** On `keyword` + `lowercase` normalizer, `\$ShellId` is lowercased inside the regex, causing `invoke_obfuscation` to false-positive match `$sHELLiD[1]`.
