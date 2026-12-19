# Issue Draft DISC-03: `pySigma-backend-opensearch` compiles `|cidr` to literal string instead of IP range

- **Target:** `SigmaHQ/pySigma-backend-opensearch` (verified across `v1.0.4`, `v2.1.0`, and latest `v2.2.0`) / `SigmaHQ/pySigma-backend-elasticsearch` (`v2.2.1`)
- **Severity:** High (0% recall on positive CIDR rules and false positives on negated CIDR rules over `keyword` IP fields, including live OTRF `Linux-Sysmon` EventID 3 telemetry)
- **Root Cause:** Class A / B (Compiler emits `Field:net\/mask` string literal)

## Minimal Reproducer
Real SigmaHQ rules: `net_connection_win_rdp_reverse_tunnel.yml`, `net_connection_win_wscript_cscript_local_connection.yml`, `net_connection_win_wscript_cscript_outbound_connection.yml`.
```yaml
detection:
  sel:
    DestinationIp|cidr: '172.16.0.0/12'
  condition: sel
```
Compiled OpenSearch query_string:
```
DestinationIp:172.16.0.0\/12
```
Minimal witness event:
```json
{"event_id": "w_os_cidr", "DestinationIp": "172.16.0.5"}
```
- **Observed behavior:** Against `keyword`-mapped IP fields, `DestinationIp:172.16.0.0\/12` matches only the literal string `"172.16.0.0/12"`, yielding 0% recall on real IP addresses (and false positives when `|cidr` is inside a negated `not filter_local_ranges` block). Mapping `DestinationIp` as `type: ip` and rewriting to `DestinationIp:[172.16.0.0 TO 172.31.255.255]` fixes all 3 real CIDR rules to 100% agreement.
