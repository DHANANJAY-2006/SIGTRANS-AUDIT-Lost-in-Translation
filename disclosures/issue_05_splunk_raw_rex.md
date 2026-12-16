# Issue Draft DISC-05: `pySigma-backend-splunk` keyword escaped wildcard emits double-escaped `| rex field=_raw`

- **Target:** `SigmaHQ/pySigma-backend-splunk` (`v3.2.0`)
- **Severity:** Medium (Silent False Negatives on escaped keyword rules)
- **Root Cause:** Class A (Transpiler lowering & backslash escaping mismatch)

## Minimal Reproducer
Real SigmaHQ rule: `rules/category/database/db_anomalous_query.yml` (`'select \*'`).
Compiled SPL:
```spl
* | rex field=_raw "(?<_rawMatch>(?i)select \\*)" | eval _rawCondition=if(isnotnull(_rawMatch), "true", "false") | search ... OR _rawCondition="true"
```
- **Observed behavior:** `select *` events fail to match `select \\*` in `| rex field=_raw` (4 FNs observed).
