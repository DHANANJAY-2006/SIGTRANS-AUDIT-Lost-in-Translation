# SIGTRANS-AUDIT

Differential Semantics, Silent Blind Spots, and Bounded Verification of Detection-as-Code (`Sigma -> SIEM`) Transpilation.

## Key Verified Results
- **E1 Compile Matrix (`3,163` SigmaHQ rules at commit `f4a212d3`):** OpenSearch `99.65%`, Splunk `99.87%`, SQLite `97.28%`, zero parse errors.
- **E3 Reference Oracle & Property/Mutation/Reproducer Suite:** **63 / 63** passing tests (`pytest`).
- **Exhaustive Differential Audit (`2,393` schema-covered real SigmaHQ rules × `2,925` events, 100% ingest parity):** **460 unique real rules** (**463 rule-backend pairs**) silently diverge under strict normalized baselines (`sqlite`: `446/1,484`, `opensearch_ci`: `6/1,539` + `4` runtime errors, `splunk`: `11/1,547`), rising to `1,316/1,539` without `lowercase_norm` and `1,282/1,535` under OpenSearch default dynamic mapping.
- **E9 Real Telemetry Replay (`2,360` authentic OTRF Windows Sysmon/PowerShell/Security + Linux `auditd` events, 100% parity):** `4/41` strict Splunk FN and `64` default OpenSearch divergences (`32` FN, `32` FP, `7` exec errors) on real host traces.
- **E11/E12 Pre-Deployment Verifier & Bounded Rewriter:** Flags **100.0% (`463/463`)** unsafe pairs (`0.053 ms` median), `3.06%` clean-safe false-block rate, and eliminates **99.33% (`443/446`)** SQLite FN, **57/59** sampled OpenSearch `.keyword` FN, **3/3** CIDR IP errors, and **3/4** rewritable Splunk rules.

## Reproducible Architecture
- `schema/`: Frozen canonical event schema (`canonical_schema_v1.json`)
- `mappings/`: Engine-specific index templates, Splunk `props.conf`, SQLite DDL
- `docker/`: Sequential single-engine testbed (`opensearch`, `splunk`)
- `data/real_telemetry/`: Authentic OTRF Security-Datasets Windows Sysmon + Linux `auditd` captures (`d9d40ef1`) with SHA-256 `provenance.json`
- `src/sigtrans/`: Reference oracle, compile matrix, differential runner, witness minimizer, defense & bounded rewriter, E9 replay
- `tests/`: Oracle conformance suite, property tests, mutation tests, modifier composition, and E10 reproducer tests
- `disclosures/`: Six reproducible upstream disclosure drafts (`DISC-01`..`DISC-06`)
- `results/`: Immutable raw runs, SHA-256 manifest, gate audit, and processed matrices
- `paper/`: Publisher-portable modular LaTeX manuscript (`main_ieee_tdsc.tex`, `main_ieee_conf.tex`, `main_generic_preprint.tex`)
