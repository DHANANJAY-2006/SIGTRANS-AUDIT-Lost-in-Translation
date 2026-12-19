# Changelog

## v1.1.0-sn (2026-12-19)
- Rebuilt manuscript into a 29-page Springer Nature journal article (`paper/main_springer.tex` and `paper/main_springer.pdf`) using official Dec 2024 `sn-jnl.cls` / `sn-mathphys-num.bst` with all 9 generated tables inlined directly (zero `\input` calls) and 27 verified BibTeX references.
- Expanded **E9 Real Telemetry** (`src/sigtrans/e9_replay.py`) to **7,113** authentic OTRF events across 16 pinned archives (`6,984` Windows Sysmon + `53` Linux `auditd`/`AUOMS_EXECVE` + `76` Linux-Sysmon; `Gate 2` strict divergences confirmed across all 3 engines and both OSes; `87` OpenSearch default divergences; `6/6` CI verifier hits).
- Executed full **1,280-rule live OpenSearch `.keyword` sweep** (`src/sigtrans/e11_opensearch_default_sweep.py`): `87.03%` (`1,114/1,280`) error reduction vs. `9.30%` (`119/1,280`) exact zero residual error without a `lowercase` normalizer.
- Fixed off-by-3 FP evaluation accounting in `src/sigtrans/e11_eval.py`: bounded SQLite rewrites now eliminate **100.0% (`446/446`)** of strict SQLite divergent rules (`0` residual).
- Added severity/category/ATT&CK impact breakdown, residual audit, and per-detector rule ablation (`src/sigtrans/journal_analyses.py`: `10/11` verifier rules show `0%` false-block rate across `3,920` clean-safe pairs; `9` `critical` and `187` `high` rules diverge silently).
- Added cross-backend and 3-era cross-version audits (`src/sigtrans/cross_backend_and_version.py`): `pySigma-backend-elasticsearch 2.2.1` emits `100.0%` (`3,152/3,152`) byte-identical Lucene DSL to OpenSearch `2.1.0`; `DuckDB 2.0.1` diverges on `1,275/1,484` SQLite-compiled rules with `39` hard conversion crashes; all 6 defects persist into latest PyPI backend releases (`opensearch 2.2.0`, `splunk 3.3.0`, `sqlite 2.3.0`).
- Submitted all 6 reproducible disclosures (`DISC-01`..`DISC-06`) live on GitHub under `DHANANJAY-2006` (`SigmaHQ/pySigma-backend-sqlite#24`, `pySigma-backend-opensearch#126`, `#127`, `pySigma-backend-splunk#126`, `#127`, `sigma-specification#233`).
- Verified **63/63** passing tests (`pytest`), SHA-256 clean-room integrity (`scripts/verify_clean_checkout.sh`), and Master Plan Gates 0–3.

## v0.1.0 (2026-12-16)
- Initial reproducible release for `SIGTRANS-AUDIT`.
- Reference Oracle `v1.0.0` + 49-test conformance, property, mutation, E6 roundtrip/timeout, and E13 integration suite.
- Full SigmaHQ E1 compile matrix (`3,163` rules, commit `f4a212d3de9f708b25982eac20488578be00dc20`).
- Sequential Docker testbed for OpenSearch `2.18.0`, Splunk Enterprise `9.4.1`, and SQLite `3.54.1` with `939/939` and `2,925/2,925` ingest parity.
- E2/E4/E5/E6/E7 differential evaluation, delta-minimized witnesses, Class A/B/C rubric, E10 disclosure drafts, E11 verifier & bounded rewriter, E12 scaling/CI benchmarks, and E13 clean-room build script.
