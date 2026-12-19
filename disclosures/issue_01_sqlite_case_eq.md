# Issue Draft DISC-01: `pySigma-backend-sqlite` emits case-sensitive `=` for backslash-free exact strings

- **Target:** `SigmaHQ/pySigma-backend-sqlite` (verified across `v1.2.4` and latest `v2.3.0` with `pySigma v2.5.0`)
- **Severity:** High (Silent False Negatives across **411** SigmaHQ rules in schema-covered differential execution)
- **Root Cause:** Class A (Transpiler / Backend Compiler Defect)

## Minimal Reproducer
```yaml
title: Repro Case Sensitivity in SQLite
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    OriginalFileName: 'ATTRIB.EXE'
  condition: sel
```
Compiled SQL (`sqliteBackend().convert_rule(rule)`):
```sql
SELECT * FROM logs WHERE OriginalFileName='ATTRIB.EXE'
```
Minimal witness event:
```json
{"event_id": "w1", "OriginalFileName": "attrib.exe"}
```
- **Intended Sigma semantics (`MATCH`):** Sigma strings are case-insensitive unless `|cased` is specified.
- **SQLite behavior (`NO_MATCH`):** SQLite `=` uses `BINARY` collation by default, whereas values containing `\` or wildcards compile to `LIKE '...' ESCAPE '\'` (which is ASCII case-insensitive). Thus `OriginalFileName: 'ATTRIB.EXE'` misses `attrib.exe`, while `Image: 'C:\Windows\attrib.exe'` matches `c:\windows\attrib.exe`.

## Proposed Fix
Emit `LOWER(col)=LOWER('...')` or `col='...' COLLATE NOCASE` (or `LIKE` when no wildcards) for case-insensitive `SigmaString` predicates when `|cased` is not set.
