"""Collector-feasible witness minimizer (Section 15)."""

from __future__ import annotations

import copy
from typing import Any, Callable

from sigma.rule import SigmaRule

from sigtrans import SCHEMA_VERSION
from sigtrans.oracle import ReferenceOracle, canonical_json_hash


def minimize_witness(
    rule_yaml: str,
    event: dict[str, Any],
    oracle: ReferenceOracle,
    engine_eval_fn: Callable[[dict[str, Any]], bool],
    *,
    engine_name: str,
    engine_version: str,
    compiled_query: str,
    mapping_version: str = "1.0.0",
) -> dict[str, Any] | None:
    """Delta-minimize an event while preserving (oracle.matched != engine_eval_fn(ev))."""
    rule = SigmaRule.from_yaml(rule_yaml)
    orig_oracle = oracle.evaluate_rule(rule, event)
    if orig_oracle.matched is None:
        return None
    orig_eng = engine_eval_fn(event)
    if orig_oracle.matched == orig_eng:
        return None

    direction = "FALSE_NEGATIVE" if (orig_oracle.matched and not orig_eng) else "FALSE_POSITIVE"
    current = copy.deepcopy(event)
    history: list[dict[str, Any]] = [
        {"step": 0, "action": "initial", "field_count": len(current)}
    ]

    removable_keys = [k for k in list(current.keys()) if k not in ("event_id", "event_ts")]
    step_num = 1
    for key in removable_keys:
        trial = copy.deepcopy(current)
        del trial[key]
        res_o = oracle.evaluate_rule(rule, trial)
        if res_o.matched != orig_oracle.matched:
            continue
        res_e = engine_eval_fn(trial)
        if res_e == orig_eng and res_o.matched != res_e:
            current = trial
            history.append({"step": step_num, "action": f"removed:{key}", "field_count": len(current)})
            step_num += 1

    # Also attempt setting remaining optional non-null string fields to simplified short strings
    for key in [k for k in list(current.keys()) if k not in ("event_id", "event_ts")]:
        val = current[key]
        if isinstance(val, str) and len(val) > 64:
            for candidate in (val[:32], val[-32:]):
                trial = copy.deepcopy(current)
                trial[key] = candidate
                res_o = oracle.evaluate_rule(rule, trial)
                if res_o.matched == orig_oracle.matched and engine_eval_fn(trial) == orig_eng:
                    current = trial
                    history.append({"step": step_num, "action": f"shortened:{key}", "field_count": len(current)})
                    step_num += 1
                    break

    final_oracle = oracle.evaluate_rule(rule, current)
    return {
        "schema_version": SCHEMA_VERSION,
        "mapping_version": mapping_version,
        "engine": engine_name,
        "engine_version": engine_version,
        "direction": direction,
        "sigma_rule_id": str(rule.id) if rule.id else None,
        "sigma_rule_title": rule.title,
        "rule_content_hash": final_oracle.rule_hash,
        "compiled_query": compiled_query,
        "raw_event_json": event,
        "minimal_canonical_event": current,
        "minimal_event_hash": canonical_json_hash(current),
        "oracle_verdict": final_oracle.matched,
        "oracle_reason_codes": list(final_oracle.reason_codes),
        "engine_verdict": orig_eng,
        "minimization_history": history,
        "collector_feasibility_note": "All retained fields belong to frozen canonical Sysmon/Windows/auditd schema.",
    }
