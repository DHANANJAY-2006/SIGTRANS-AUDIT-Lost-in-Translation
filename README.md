# SIGTRANS-AUDIT

Differential Semantics, Silent Blind Spots, and Bounded Verification of Detection-as-Code (`Sigma -> SIEM`) Transpilation.

## Key Verified Results
- **E1 Compile Matrix (`3,163` SigmaHQ rules at commit `f4a212d3`) & Cross-Backend Generalization:** OpenSearch `99.65%`, Splunk `99.87%`, SQLite `97.28%`, zero parse errors. `pySigma-backend-elasticsearch 2.2.1` emits **100.0% (`3,152/3,152`)** byte-identical Lucene DSL to OpenSearch `2.1.0`; `DuckDB 2.0.1` diverges on **1,275/1,484** activated SQLite-compiled rules (including **39** hard `Conversion Error` crashes on `'true'`/`'false'`).
- **E3 Reference Oracle & Property/Mutation/Reproducer Suite:** **63 / 63** passing tests (`pytest`).
- **Exhaustive Differential Audit (`2,393` schema-covered real SigmaHQ rules × `2,925` events, 100% ingest parity):** **460 unique real rules** (**463 rule-backend pairs**: `Class A: 424`, `Class C: 35`, `Class B: 4`) silently diverge under strict normalized baselines (`sqlite`: `446/1,484`, `opensearch_ci`: `6/1,539` + `4` runtime errors, `splunk`: `11/1,547`), rising to `1,316/1,539` without `lowercase_norm` and `1,282/1,535` under OpenSearch default dynamic mapping. Notably, `9` `critical` (`21.95%`) and `187` `high` (`26.45%`) activated rules fail silently.
- **E9 Real Telemetry Replay (`7,113` authentic OTRF events: `6,984` Windows Sysmon + `53` Linux `auditd` + `76` Linux-Sysmon, 100% parity):** **6 strict divergences** across all 3 engines and both OSes (`sqlite`: `1/53`, `opensearch_ci`: `1/57` + `4` exec errors, `splunk`: `4/57`) and **87** default OpenSearch divergences (`44` FN, `43` FP, `8` exec errors); pre-deployment verifier flags `6/6` (`100.0%`).
- **E11/E12 Pre-Deployment Verifier & Bounded Rewriter:** Flags **100.0% (`463/463`)** unsafe pairs (`0.053 ms` median, `10/11` rules at `0%` false-block rate, `3.06%` overall clean-safe false blocks), and eliminates **100.0% (`446/446`)** SQLite error rules (`0` residual), **87.03% (`1,114/1,280`)** error-reduced across all OpenSearch default-dynamic rules (`9.30%` zero-error without CI), **3/3** OS CIDR fixed, and **3/4** rewritable Splunk rules (`N=10` CIs).
- **E10 Live Upstream Disclosures (`DISC-01`..`DISC-06`):** Submitted live on 2026-12-19 (`SigmaHQ/pySigma-backend-sqlite#24`, `pySigma-backend-opensearch#126`, `#127`, `pySigma-backend-splunk#126`, `#127`, `sigma-specification#233`) and verified persistent across legacy, pinned, and latest PyPI backend releases (`opensearch 2.2.0`, `splunk 3.3.0`, `sqlite 2.3.0`).

## Reproducible Architecture
- `schema/`: Frozen canonical event schema (`canonical_schema_v1.json`)
- `mappings/`: Engine-specific index templates, Splunk `props.conf`, SQLite DDL
- `docker/`: Sequential single-engine testbed (`opensearch`, `splunk`)
- `data/real_telemetry/`: Authentic OTRF Security-Datasets Windows Sysmon + Linux `auditd`/`Linux-Sysmon` captures (`d9d40ef1`, 16 archives) with SHA-256 `provenance.json`
- `src/sigtrans/`: Reference oracle, compile matrix, differential runner, witness minimizer, defense & bounded rewriter, E9 replay, severity/ablation & cross-backend/version audits
- `tests/`: Oracle conformance suite, property tests, mutation tests, modifier composition, and E10 reproducer tests
- `disclosures/`: Six live upstream `SigmaHQ` disclosure issues (`DISC-01`..`DISC-06`, links in `submitted_issues.json`)
- `results/`: Immutable raw runs, SHA-256 manifest, gate audit, and processed matrices
- `paper/`: Springer Nature (`sn-jnl.cls`) journal manuscript (`main_springer.tex`) and generated figures/tables
