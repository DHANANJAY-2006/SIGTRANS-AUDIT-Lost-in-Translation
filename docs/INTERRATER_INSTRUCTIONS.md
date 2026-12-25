# Blind Second-Annotator Instructions: Root-Cause Attribution (Class A / B / C)

Thank you for serving as an independent second annotator on a stratified blind sample of **70 rule–engine divergence pairs** (`docs/interrater_blind_sample.csv`) from our Sigma-to-SIEM differential auditing study.

## How to Label
Open `docs/interrater_blind_sample.csv` in any spreadsheet editor (Excel, LibreOffice, Google Sheets, or CSV editor). For each row (`sample_id` `IRR-001` through `IRR-070`), inspect:
- `engine` and `engine_mapping_context` (the exact database/SIEM schema configuration under test),
- `detection_yaml` (the Sigma rule's `detection` block),
- `compiled_query` (the query emitted by `pySigma`),
- `divergence_direction` (`FN` = engine missed an event the Sigma oracle matched; `FP` = engine matched an event the Sigma oracle rejected), and
- `sample_witness_event` (a concrete JSON event where the oracle and compiled query disagreed).

Fill in the **`rater2_class`** column with exactly one of **`Class A`**, **`Class B`**, or **`Class C`** using the rubric below (and optionally record a short rationale in `rater2_notes`).

---

## Classification Rubric

### `Class A` — Transpiler / Backend Compiler Defect
Assign **`Class A`** when:
1. Sigma's intended matching semantics is unambiguous for the predicate, **and**
2. The target query engine *can* natively express that intended behavior under the given schema/mapping, **but**
3. The `pySigma` backend emits an incorrect, inconsistent, or silently degraded query (for example: emitting case-sensitive binary `=` instead of case-insensitive comparison; wrapping a regex in `/.*(...).*/` or passing bad backslash escapes so queries drop matches; lowering `null` to `NOT field=*` where JSON `null` matches `=*`).

### `Class B` — Engine Semantic Limitation
Assign **`Class B`** when:
1. The `pySigma` backend emits the most faithful native idiom available in the target query dialect, **but**
2. Fundamental engine behavior, tokenizer/breaker rules, single-field normalizer trade-offs (e.g., a `lowercase` normalizer on a single `keyword` field breaking a case-sensitive regex), regex dialect limits (e.g., `.` matching vs. excluding `\n` without `(?s)`), or lack of ICU Unicode folding prevents full semantic equivalence.

### `Class C` — Sigma Specification Ambiguity
Assign **`Class C`** when:
1. Reasonable implementations or collectors legitimately disagree because the Sigma specification leaves the boundary underspecified or inconsistent with standard typed telemetry (for example: stringified booleans such as `Initiated: 'true'` / `'false'` in Sigma rules vs. native boolean `true` / `false` in JSON and `INTEGER` `1` / `0` columns in typed SQL schemas; or `null` vs. `missing` vs. `""` vs. `[]` edge semantics).

---

## Returning Your Labels
Once all 70 rows in `rater2_class` are filled, save `docs/interrater_blind_sample.csv` and run:
```bash
PYTHONPATH=src .venv/bin/python -m sigtrans.interrater --score
```
to compute raw agreement, confusion matrix, and Cohen's $\kappa$.
