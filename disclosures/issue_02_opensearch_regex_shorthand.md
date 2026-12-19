# Issue Draft DISC-02: `pySigma-backend-opensearch` silently passes `\s`, `\d`, `\w` into Lucene regexes

- **Target:** `SigmaHQ/pySigma-backend-opensearch` (verified across `v1.0.4`, `v2.1.0`, and latest `v2.2.0`) / `SigmaHQ/pySigma-backend-elasticsearch` (`v2.2.1` — 100% identical Lucene DSL across all 3,152 compiled SigmaHQ rules)
- **Severity:** High (Silent False Negatives on PowerShell/obfuscation detection rules)
- **Root Cause:** Class A / B (Compiler fails to reject or translate unsupported PCRE shorthand classes)

## Minimal Reproducer
Real SigmaHQ rule: `proc_creation_win_hktl_wsass.yml` / `proc_creation_win_hktl_invoke_obfuscation_obfuscated_iex_commandline.yml`
```yaml
detection:
  sel:
    CommandLine|re: '\$ShellId\[\s*\d{1,3}\s*\]'
  condition: sel
```
Compiled OpenSearch Lucene query:
```
CommandLine:/.*(\$ShellId\[\s*\d{1,3}\s*\]).*/
```
- **Observed behavior:** While `\b` raises `SigmaFeatureNotSupportedByBackendError`, `\s`, `\d`, and `\w` compile without error. OpenSearch/Lucene `RegExp` does **not** recognize PCRE character-class shorthands and instead interprets `\s` as literal `'s'` and `\d` as literal `'d'`, causing `$ShellId[1]` to silently fail (`False Negative`).

## Proposed Fix
Either translate `\d` -> `[0-9]`, `\s` -> `[ \t\r\n\f]`, `\w` -> `[A-Za-z0-9_]` during regex lowering, or raise `SigmaFeatureNotSupportedByBackendError` alongside `\b` instead of silently emitting broken Lucene regexes.
