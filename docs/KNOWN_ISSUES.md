# Known Issues & Scope Boundaries (Section 30)

1. **Architecture / Rosetta Note:** OpenSearch (`2.18.0`) and SQLite (`3.54.1`) execute natively on Apple Silicon `arm64`, whereas `splunk/splunk:9.4.1` runs as `linux/amd64` under Docker Desktop Rosetta emulation. Therefore, cross-engine absolute wall-clock latency should not be compared; only within-engine relative overhead (original vs. rewritten) is reported.
2. **E8 Correlation Exclusion:** Multi-event correlation rules and temporal sliding windows (`E8`) are excluded to keep single-event detection semantics exhaustive and exact.
3. **E9 Real Host Collector Gate:** Host collector scripts (`scripts/e9_telemetry/win_sysmon_capture.ps1` and `kali_auditd_capture.sh`) are ready; authentic Windows Sysmon / Linux `auditd` log replay requires running those scripts on a host Windows/Linux VM (`data/real_telemetry/`).
4. **Upstream Disclosure Status:** Issues `DISC-01`–`DISC-06` are prepared in `disclosures/` and await maintainer submission and tracking.
