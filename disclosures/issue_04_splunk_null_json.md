# Issue Draft DISC-04: `pySigma-backend-splunk` `null` and negated `null` translations diverge under JSON ingestion

- **Target:** `SigmaHQ/pySigma-backend-splunk` (verified across `v2.1.0`, `v3.2.0`, and latest `v3.3.0`)
- **Severity:** High (Silent False Negatives and False Positive bursts on missing/null-filtered rules)
- **Root Cause:** Class A / C (Backend `NOT field=*` assumption vs Splunk `INDEXED_EXTRACTIONS=json`)

## Minimal Reproducer
Real SigmaHQ rules: `proc_creation_win_vscode_tunnel_execution.yml`, `proc_creation_win_vscode_tunnel_renamed_execution.yml`, `proc_creation_win_whoami_parent_anomaly.yml`.
```yaml
detection:
  sel:
    CommandLine|endswith: '.exe tunnel'
  flt_null:
    OriginalFileName: null
  condition: sel and flt_null   # or selection and not filter_null
```
Compiled SPL (`SplunkBackend().convert_rule(rule)`):
```spl
NOT OriginalFileName=* CommandLine="*.exe tunnel"
```
Minimal witness event (JSON ingested with `INDEXED_EXTRACTIONS=json` / `KV_MODE=json`):
```json
{"event_id": "w_spl_null", "OriginalFileName": null, "CommandLine": "tool.exe tunnel"}
```
- **Observed behavior:** In Splunk 9.4.1 with JSON extraction, `OriginalFileName: null` satisfies `OriginalFileName=*` (treating JSON `null` as a present field value), so `NOT OriginalFileName=*` evaluates to **False** (False Negative), and negated `NOT NOT OriginalFileName=*` evaluates to **True** (False Positive when rule intends to exclude `null`).

## Proposed Fix
Document `KV_MODE`/`INDEXED_EXTRACTIONS` null-handling requirements and emit `(NOT field=* OR field="null")` / `(field=* AND field!="null")` or `isnull(field)` checks where JSON `null` values can appear.
