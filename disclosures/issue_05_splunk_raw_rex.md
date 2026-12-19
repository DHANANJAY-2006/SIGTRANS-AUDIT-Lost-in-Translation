# Issue Draft DISC-05: `pySigma-backend-splunk` keyword escaped wildcard emits double-escaped `| rex field=_raw`

- **Target:** `SigmaHQ/pySigma-backend-splunk` (verified across `v3.2.0` and latest `v3.3.0`)
- **Severity:** Medium (Silent False Negatives on escaped keyword rules; **47** FNs observed on `db_anomalous_query.yml` across exhaustive batch)
- **Root Cause:** Class A (Transpiler lowering & backslash escaping mismatch)

## Minimal Reproducer
Real SigmaHQ rule: `rules/category/database/db_anomalous_query.yml` (`'select \*'`).
Compiled SPL:
```spl
* | rex field=_raw "(?<_rawMatch>(?i)select \\*)" | eval _rawCondition=if(isnotnull(_rawMatch), "true", "false") | search ... OR _rawCondition="true"
```
- **Observed behavior:** `select *` events fail to match `select \\*` in `| rex field=_raw` (`47` FNs observed in exhaustive differential execution; `v3.2.0` and `v3.3.0` also emit `| regex _raw="(?i)select \\*"` on standalone keyword `'select \*'`).
