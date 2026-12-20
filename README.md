# SIGTRANS-AUDIT

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25460660.svg)](https://doi.org/10.5281/zenodo.25460660)

Reference Semantics, Silent Blind Spots, and Bounded Static Auditing of Detection-as-Code (`Sigma -> SIEM`) Transpilation.

- **Permanent Zenodo Archive (`v1.2.0`):** <https://doi.org/10.5281/zenodo.25460660>
- **GitHub Release (`v1.2.0`):** <https://github.com/DHANANJAY-2006/SIGTRANS-AUDIT-Lost-in-Translation/releases/tag/v1.2.0>

## Key Verified Results (`v1.2.0`)
- **Compile Matrix (`3,163` SigmaHQ rules at commit `f4a212d3`) & Cross-Backend Behavior:** OpenSearch `99.65%` (`3,152/3,163`), Splunk `99.87%` (`3,159/3,163`), SQLite `97.28%` (`3,077/3,163`), zero YAML parse errors. `pySigma-backend-elasticsearch 2.2.1` emits **100.0% (`3,152/3,152`)** byte-identical Lucene DSL to OpenSearch `2.1.0` (shared-codebase regression check). Running SQLite-compiled SQL in non-native `DuckDB 2.0.1` diverges on **1,883/2,041** (`92.26%`) activated rules (plus **41** crashes).
- **Reference Oracle & Independent Cross-Checks:** **66 / 66** passing `pytest` checks, **120** Hypothesis examples, **300** AST/event mutations, end-to-end EVTX-structured **Zircolite `v4.11.0`** (`b5e15df`: `150/150` clean controls, `639/641` SQLite divergences mitigated, catches `1/46` live host miss; pre-flattened JSONL drops `49` `Provider_Name` rules unless mapped), and pure-Rust **Chainsaw `v2.18.1`** (`47/50` clean controls; `32/44` Chainsaw-loadable contested rules, exposing missing-field negation, boolean coercion, and Unicode as contestable spec boundaries).
- **Exhaustive Differential Audit (`2,393` schema-covered rules × `6,957` synthetic events, 100% ingest parity):** **663/2,104 (`31.51%`)** activated rules (**664 unique, 674 pairs**: `Class A: 617`, `Class C: 36`, `Class B: 21`) diverge under strict normalized baselines (`sqlite`: `641/2,041` [`31.41%`], **89.6% [`604/674`]** from `DISC-01` `=`; `opensearch_ci`: `6/2,095` [`0.29%`] + `4` runtime errors; `splunk`: `26/2,104` [`1.24%` activated] + 1 unactivated FP), rising to `1,923/2,095` (`91.79%`) without `lowercase` normalization and `1,837/2,091` (`87.85%`) under OpenSearch default dynamic mapping.
- **Logsource-Filtered Live Host Telemetry Replay (`9,143` authentic events, `2,227` applicable rules, 100% ingest parity):** Confirms **1** live Windows FN in strict uncollated SQLite (`1/46` activated rules, caught by Zircolite) alongside **0** misses on normalized OpenSearch CI and Splunk JSON, expanding to **9** under No-CI OpenSearch and **73** under default dynamic mapping.
- **Pre-Deployment CI Gate & Bounded Rewriter:** Detects **100.0% (`674/674`)** audit-set unsafe pairs (`0/5,356` construct-clean blocks; `57/5,571` preventive blocks), generalizes on unseen disjoint `seed=43` excluded cloud/proxy rules (`41/42 = 97.62%` precision, `41/41` rewrites, `0/144` activated leaks out of 200 disjoint safe rules), preserves rewrite stability over `600` synthetic events (`640/640` SQLite, `3/3` OpenSearch CIDR), eliminates `639/640` (`99.84%`) rewritable SQLite rules, and reduces error on `1,769/1,836` (`96.35%`) default OpenSearch rules.
- **Live Upstream Disclosures (`DISC-01`..`DISC-06`):** Submitted on `SigmaHQ` GitHub (`SigmaHQ/pySigma-backend-sqlite#24`, `pySigma-backend-opensearch#126`, `#127`, `pySigma-backend-splunk#126`, `#127`, `sigma-specification#233`) with community feedback incorporated on `#233` and `#126` (plus verbatim Lucene `MatchNoDocsQuery` reproduction in `results/e10_opensearch_126_verification.json`).

## Reproducible Architecture
- `schema/`: Frozen canonical event schema (`canonical_schema_v1.json`, `46` top-level fields / `49` schema paths)
- `mappings/`: Engine-specific index templates, Splunk `props.conf`, SQLite typed & `TEXT` DDLs
- `docker/`: Sequential single-engine testbed (`opensearch`, `splunk`)
- `data/real_telemetry/`: Authentic OTRF (`d9d40ef1`, `16` archives) + `auditlogsbench` (`369ad441`, `3` Linux `auditd` logs) with SHA-256 `provenance.json`
- `src/sigtrans/`: Reference oracle, compile matrix, differential runner, witness minimizer, static CI gate & bounded rewriter, logsource-routed replay, Zircolite/held-out validation scripts
- `tests/`: `66` unit/conformance, Hypothesis property, mutation, modifier composition, and disclosure reproducer tests
- `disclosures/`: Six live upstream `SigmaHQ` disclosure issues (`DISC-01`..`DISC-06`, links in `submitted_issues.json`)
- `results/`: Immutable raw runs, SHA-256 manifest (`manifest_hashes.sha256`), gate audit, and processed matrices
- `paper/`: *SN Computer Science* (`sn-jnl.cls`) 42-page journal manuscript (`manuscript.tex` / `manuscript.pdf`), 8 vector figures, auto-synced tables, Appendices A–C, and 43 verified BibTeX references
