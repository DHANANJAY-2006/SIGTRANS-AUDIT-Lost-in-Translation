# E7 & E8 Scope & Modifier Decisions (Sections 24–25)

## E7: `base64` and `base64offset` Decision
- **`base64` (`|base64|contains`):** Validated in `tests/test_e7_modifier_composition.py`; `pySigma` expands `SigmaBase64Modifier` into a concrete `SigmaString` before backend lowering, and Oracle + all three backends agree cleanly.
- **`base64offset`:** Appears in only 7 of 3,163 SigmaHQ rules (0.22%). Per Section 24 ("`base64offset` excluded unless implemented and validated correctly"), we do not claim `base64offset` divergence prevalence in our core findings, while our Oracle supports `SigmaExpansion` evaluation when encountered.
- **Modifier Composition Chains Tested (`tests/test_e7_modifier_composition.py`):**
  1. `windash` all 5 dash/slash variants (`-`, `/`, `–`, `—`, `―`)
  2. `windash|contains|all` vs `contains|windash|all` order commutativity
  3. `cidr` non-octet boundaries (`/12`, `/20`) and malformed IP string (`172.16.999.1`) false positive in SQLite `LIKE`
  4. `re|i|m|s` combined regex flags

## E8: Correlation & Time-Window Exclusion Decision
- **Decision:** Excluded from core single-event study per Section 25 ("Default recommendation: exclude from the core paper unless it becomes a major result").
- **Empirical Justification:** In the frozen SigmaHQ `rules/` corpus (`commit f4a212d3de9f`, 3,163 YAML files), `0` correlation rules exist under `rules/`, and our three primary engines lack uniform cross-backend correlation semantics (SQLite has no native streaming window engine).
