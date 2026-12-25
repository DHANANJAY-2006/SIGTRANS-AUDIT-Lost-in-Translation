# Root-Cause Accountability Rubric (Section 16)

Every confirmed divergence is assigned exactly one primary root-cause class (`Class A`, `Class B`, or `Class C`) strictly from recorded evidence (AST, compiled query, engine documentation/behavior, and Sigma specification):

## Class A — Transpiler / Backend Compiler Defect
- **Criteria:** The Sigma AST is valid and Sigma's intended semantics is unambiguous, and the target engine *can* express the intended semantics faithfully, **but** the `pySigma` backend generates a semantically wrong query.
- **Required Evidence:** Concrete Sigma rule/AST + compiled query + target engine rewrite showing the engine supports the intended behavior when compiled properly.
- **Examples:**
  1. `pySigma-backend-sqlite`: exact strings without backslashes/wildcards compile to case-sensitive `col='VAL'` instead of `LOWER(col)=LOWER('VAL')` or `LIKE`, whereas strings with backslashes compile to case-insensitive `LIKE`.
  2. `pySigma-backend-opensearch`: wrapping `|re` patterns in `/.*(...).*/` pushes bounded-quantifier rules past Lucene's `max_determinized_states` work limit (failing even at `1,000,000` effort, silently degrading to `MatchNoDocsQuery`, whereas unwrapped patterns pass at `200,000`).
  3. `pySigma-backend-splunk`: JSON `null` checks emit `NOT Field=*` / `NOT NOT Field=*`, and escaped keyword wildcards (`'select \*'`) compile to `| rex field=_raw "(?i)select \\*"` with double-escaping/raw-JSON dependence.

## Class B — Engine Semantic Limitation
- **Criteria:** The backend emits the best available idiom in the target query language, **but** the target engine itself cannot express or execute Sigma's intended semantics uniformly (due to dialect constraints, type model, or analyzer architecture).
- **Required Evidence:** Engine query behavior/docs + failed/refused rewrite demonstration across target dialect.
- **Examples:**
  1. OpenSearch Lucene `RegExp` matches `\n` under `.*` by default (unlike PCRE/RE2) and lacks `\b` word-boundary assertions and lookarounds.
  2. OpenSearch `keyword` index normalizer dilemma: raw `keyword` breaks Sigma case-insensitive strings (1,920 rules), while a `lowercase` normalizer silently breaks case-sensitive `|re` (`invoke_obfuscation` FP) and `|cased`.
  3. OpenSearch dynamic `text+keyword` mapping breaks unconfigured `|cidr` rules (whereas properly mapped `type: ip` fields with `ignore_malformed: true` support `pySigma`'s CIDR `query_string` output natively).
  4. Splunk `| where 'Image'='ParentImage'` is case-sensitive, `IN ("*-a*b*")` exhibits multi-wildcard token-boundary misses, and `| rex`/`| regex` `.` excludes `\n` without `(?s)`.
  5. SQLite/Splunk ASCII-only casefolding misses non-ASCII Unicode literals (`À`/`à`, `È`/`è`), and SQLite flat columns conflate JSON `null` with `missing`.

## Class C — Sigma Specification Ambiguity
- **Criteria:** Reasonable implementations legitimately diverge because the Sigma rule specification leaves edge behavior underspecified (or real SigmaHQ rules conflict with typed collector schemas).
- **Required Evidence:** Multiple plausible interpretations across engines and/or lack of conformance tests in upstream Sigma spec.
- **Examples:**
  1. JSON `null` vs `missing` vs `""` vs `[]` under `null` and `exists` predicates (`INDEXED_EXTRACTIONS=json` in Splunk treats `null` as matching `field=*`, OpenSearch `_exists_` treats `""` as existing and `[]`/`[null]` as non-existing, SQLite conflates `missing` and `null`).
  2. Boolean-as-string authoring convention in SigmaHQ (`Initiated: 'true'`) vs typed JSON boolean collectors (`"Initiated": true`) and SQLite `INTEGER` `1/0` representation (`36` divergences).
  3. Array-valued fields containing `null` (`["admin", null]`) under `Field: null` and `not filter`.
