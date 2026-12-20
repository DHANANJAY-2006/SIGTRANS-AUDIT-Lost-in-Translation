"""Reference operational semantics oracle for Sigma single-event rules (E3).

Design requirements (Section 14):
- Deterministic, versioned (ORACLE_VERSION), backend-independent.
- Explicit reason codes for every verdict:
  MATCH, NO_MATCH, NULL_VALUE, MISSING_FIELD, EMPTY_STRING, EMPTY_ARRAY,
  TYPE_MISMATCH, PARSE_ERROR, UNSUPPORTED_CONSTRUCT, REGEX_COMPILE_ERROR,
  REGEX_TIMEOUT, NEGATION_APPLIED, ARRAY_ELEMENT_MATCH, KEYWORD_MATCH.
- Classical two-valued evaluation at Boolean connectives so three-valued
  engine divergences under NOT/filter are surfaced cleanly.
- Includes canonical event_hash, rule_hash, and backend-independent ast_hash.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from sigtrans import ORACLE_VERSION

_SENTINEL_MISSING = object()


@dataclass(frozen=True)
class OracleResult:
    """Deterministic evaluation verdict and provenance for (rule, event)."""

    oracle_version: str
    status: str  # MATCH | NO_MATCH | PARSE_ERROR | UNSUPPORTED | ERROR
    matched: bool | None
    reason_codes: tuple[str, ...]
    event_hash: str
    rule_hash: str
    ast_hash: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "oracle_version": self.oracle_version,
            "status": self.status,
            "matched": self.matched,
            "reason_codes": list(self.reason_codes),
            "event_hash": self.event_hash,
            "rule_hash": self.rule_hash,
            "ast_hash": self.ast_hash,
            "detail": self.detail,
        }


def canonical_json_hash(obj: Any) -> str:
    """Compute stable SHA-256 over canonical JSON representation."""
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ast_signature(node: Any) -> str:
    """Compute a deterministic backend-independent structural representation of a Sigma AST."""
    if isinstance(node, ConditionAND):
        return f"AND({','.join(_ast_signature(a) for a in node.args)})"
    if isinstance(node, ConditionOR):
        return f"OR({','.join(_ast_signature(a) for a in node.args)})"
    if isinstance(node, ConditionNOT):
        return f"NOT({','.join(_ast_signature(a) for a in node.args)})"
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return f"EQ({node.field},{_value_signature(node.value)})"
    if isinstance(node, ConditionValueExpression):
        return f"KW({_value_signature(node.value)})"
    return f"UNK({type(node).__name__})"


def _value_signature(val: Any) -> str:
    if isinstance(val, SigmaCasedString):
        return f"CASED:{repr(val.s)}"
    if isinstance(val, SigmaString):
        return f"STR:{repr(val.s)}"
    if isinstance(val, SigmaRegularExpression):
        flags = "".join(sorted(val.sigma_to_re_flag[f] for f in val.flags))
        return f"RE/{flags}/{val.regexp.s}"
    if isinstance(val, SigmaCompareExpression):
        return f"CMP({val.op.name},{val.number.number})"
    if isinstance(val, SigmaCIDRExpression):
        return f"CIDR({val.cidr})"
    if isinstance(val, SigmaExists):
        return f"EXISTS({val.exists})"
    if isinstance(val, SigmaNull):
        return "NULL"
    if isinstance(val, SigmaBool):
        return f"BOOL({val.boolean})"
    if isinstance(val, SigmaNumber):
        return f"NUM({val.number})"
    if isinstance(val, SigmaFieldReference):
        return f"FREF({val.field},{val.starts_with},{val.ends_with})"
    if isinstance(val, SigmaExpansion):
        return f"EXP({','.join(_value_signature(v) for v in val.values)})"
    return f"VAL({type(val).__name__}:{repr(val)})"


def _resolve_field(event: dict[str, Any], field_path: str) -> Any:
    """Resolve dotted field paths cleanly, returning _SENTINEL_MISSING if absent."""
    if field_path in event:
        return event[field_path]
    curr: Any = event
    for part in field_path.split("."):
        if isinstance(curr, dict) and part in curr:
            curr = curr[part]
        else:
            return _SENTINEL_MISSING
    return curr


@lru_cache(maxsize=65536)
def _compile_sigma_regex_cached(parts_tuple: tuple[Any, ...], case_sensitive: bool, anchored: bool) -> re.Pattern[str]:
    parts: list[str] = ["^"] if anchored else []
    for item in parts_tuple:
        if item == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif item == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(item, str):
            parts.append(re.escape(item))
        else:
            raise ValueError(f"Unsupported SigmaString part: {item!r}")
    if anchored:
        parts.append("$")
    flags = re.DOTALL | (0 if case_sensitive else re.IGNORECASE)
    return re.compile("".join(parts), flags)


@lru_cache(maxsize=16384)
def _compile_pcre_cached(pattern: str, flags: int) -> re.Pattern[str]:
    return re.compile(pattern, flags)


def _sigma_string_to_regex(
    s: SigmaString, case_sensitive: bool, *, anchored: bool = True
) -> re.Pattern[str]:
    """Compile SigmaString (literals + SpecialChars wildcards) to Python regex.

    Sigma wildcards match any characters including newlines (re.DOTALL).
    Default Sigma strings are case-insensitive unless SigmaCasedString is used.
    """
    return _compile_sigma_regex_cached(tuple(s.s), case_sensitive, anchored)


def _iter_keyword_scalars(obj: Any, *, _root: bool = True) -> list[Any]:
    """Extract all searchable non-null payload scalar values for keyword rules.

    Excludes non-payload harness metadata (event_id, event_ts) at the top level.
    """
    out: list[Any] = []
    if obj is None:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _root and k in ("event_id", "event_ts"):
                continue
            out.extend(_iter_keyword_scalars(v, _root=False))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_iter_keyword_scalars(v, _root=False))
    else:
        out.append(obj)
    return out


class ReferenceOracle:
    """Reference evaluator for Sigma single-event detection rules."""

    def __init__(self, version: str = ORACLE_VERSION) -> None:
        self.version = version

    def evaluate_yaml(self, rule_yaml: str, event: dict[str, Any]) -> OracleResult:
        """Parse Sigma YAML and evaluate against a single canonical event."""
        event_hash = canonical_json_hash(event)
        rule_hash = hashlib.sha256(rule_yaml.encode("utf-8")).hexdigest()
        try:
            rule = SigmaRule.from_yaml(rule_yaml)
        except (SigmaError, Exception) as exc:
            return OracleResult(
                oracle_version=self.version,
                status="PARSE_ERROR",
                matched=None,
                reason_codes=("PARSE_ERROR",),
                event_hash=event_hash,
                rule_hash=rule_hash,
                ast_hash="",
                detail=str(exc),
            )
        return self.evaluate_rule(rule, event, rule_hash=rule_hash, event_hash=event_hash)

    def evaluate_rule(
        self,
        rule: SigmaRule,
        event: dict[str, Any],
        *,
        rule_hash: str | None = None,
        event_hash: str | None = None,
        ast_hash: str | None = None,
    ) -> OracleResult:
        """Evaluate a parsed SigmaRule against a single canonical event."""
        ev_h = event_hash or canonical_json_hash(event)
        r_h = rule_hash or canonical_json_hash(rule.to_dict())

        if not rule.detection or not rule.detection.parsed_condition:
            return OracleResult(
                oracle_version=self.version,
                status="PARSE_ERROR",
                matched=None,
                reason_codes=("PARSE_ERROR",),
                event_hash=ev_h,
                rule_hash=r_h,
                ast_hash="",
                detail="Rule has no parsed condition",
            )

        if len(rule.detection.parsed_condition) != 1:
            return OracleResult(
                oracle_version=self.version,
                status="UNSUPPORTED",
                matched=None,
                reason_codes=("UNSUPPORTED_CONSTRUCT",),
                event_hash=ev_h,
                rule_hash=r_h,
                ast_hash="",
                detail="Multi-condition rules are out of single-event scope",
            )

        cond_ast = rule.detection.parsed_condition[0].parsed
        if cond_ast is None:
            return OracleResult(
                oracle_version=self.version,
                status="PARSE_ERROR",
                matched=None,
                reason_codes=("PARSE_ERROR",),
                event_hash=ev_h,
                rule_hash=r_h,
                ast_hash="",
                detail="Condition AST is None",
            )

        ast_h = ast_hash or hashlib.sha256(_ast_signature(cond_ast).encode("utf-8")).hexdigest()
        reasons: list[str] = []

        try:
            matched = self._eval_node(cond_ast, event, reasons)
        except _UnsupportedConstructError as exc:
            reasons.append("UNSUPPORTED_CONSTRUCT")
            return OracleResult(
                oracle_version=self.version,
                status="UNSUPPORTED",
                matched=None,
                reason_codes=tuple(dict.fromkeys(reasons)),
                event_hash=ev_h,
                rule_hash=r_h,
                ast_hash=ast_h,
                detail=str(exc),
            )
        except _RegexError as exc:
            reasons.append("REGEX_COMPILE_ERROR")
            return OracleResult(
                oracle_version=self.version,
                status="ERROR",
                matched=None,
                reason_codes=tuple(dict.fromkeys(reasons)),
                event_hash=ev_h,
                rule_hash=r_h,
                ast_hash=ast_h,
                detail=str(exc),
            )

        final_code = "MATCH" if matched else "NO_MATCH"
        ordered_reasons = tuple(dict.fromkeys([final_code, *reasons]))
        return OracleResult(
            oracle_version=self.version,
            status=final_code,
            matched=matched,
            reason_codes=ordered_reasons,
            event_hash=ev_h,
            rule_hash=r_h,
            ast_hash=ast_h,
            detail="",
        )

    def _eval_node(self, node: Any, event: dict[str, Any], reasons: list[str]) -> bool:
        if isinstance(node, ConditionAND):
            # Evaluate all children deterministically if any child can raise UNSUPPORTED
            results = [self._eval_node(arg, event, reasons) for arg in node.args]
            return all(results)

        if isinstance(node, ConditionOR):
            results = [self._eval_node(arg, event, reasons) for arg in node.args]
            return any(results)

        if isinstance(node, ConditionNOT):
            reasons.append("NEGATION_APPLIED")
            return not self._eval_node(node.args[0], event, reasons)

        if isinstance(node, ConditionFieldEqualsValueExpression):
            return self._eval_field_expr(node.field, node.value, event, reasons)

        if isinstance(node, ConditionValueExpression):
            return self._eval_keyword_expr(node.value, event, reasons)

        raise _UnsupportedConstructError(f"Unsupported condition AST node: {type(node).__name__}")

    def _eval_field_expr(
        self, field_name: str, expected: Any, event: dict[str, Any], reasons: list[str]
    ) -> bool:
        if isinstance(expected, SigmaExpansion):
            return any(self._eval_field_expr(field_name, sub, event, reasons) for sub in expected.values)

        if isinstance(expected, SigmaQueryExpression):
            raise _UnsupportedConstructError("SigmaQueryExpression is backend-specific")

        raw_val = _resolve_field(event, field_name)

        # Handle field existence check (SigmaExists)
        if isinstance(expected, SigmaExists):
            if raw_val is _SENTINEL_MISSING:
                reasons.append("MISSING_FIELD")
                exists = False
            elif raw_val is None:
                reasons.append("NULL_VALUE")
                exists = False
            elif isinstance(raw_val, list) and len(raw_val) == 0:
                reasons.append("EMPTY_ARRAY")
                exists = True
            else:
                if raw_val == "":
                    reasons.append("EMPTY_STRING")
                exists = True
            return exists if expected.exists else (not exists)

        # Handle SigmaNull (Field: null matches MISSING or NULL)
        if isinstance(expected, SigmaNull):
            if raw_val is _SENTINEL_MISSING:
                reasons.append("MISSING_FIELD")
                return True
            if raw_val is None:
                reasons.append("NULL_VALUE")
                return True
            if raw_val == "":
                reasons.append("EMPTY_STRING")
                return False
            if isinstance(raw_val, list):
                if len(raw_val) == 0:
                    reasons.append("EMPTY_ARRAY")
                    return False
                if any(el is None for el in raw_val):
                    reasons.append("ARRAY_ELEMENT_MATCH")
                    reasons.append("NULL_VALUE")
                    return True
            return False

        # Handle SigmaFieldReference (FieldA|fieldref: FieldB)
        if isinstance(expected, SigmaFieldReference):
            if raw_val is _SENTINEL_MISSING:
                reasons.append("MISSING_FIELD")
                return False
            if raw_val is None:
                reasons.append("NULL_VALUE")
                return False
            ref_val = _resolve_field(event, expected.field)
            if ref_val is _SENTINEL_MISSING or ref_val is None:
                reasons.append("MISSING_FIELD" if ref_val is _SENTINEL_MISSING else "NULL_VALUE")
                return False
            return self._match_field_ref(raw_val, ref_val, expected, reasons)

        # All other predicates require the field to be present and non-null
        if raw_val is _SENTINEL_MISSING:
            reasons.append("MISSING_FIELD")
            return False
        if raw_val is None:
            reasons.append("NULL_VALUE")
            return False

        # Array existential semantics: match if any element matches
        if isinstance(raw_val, list):
            if len(raw_val) == 0:
                reasons.append("EMPTY_ARRAY")
                return False
            for el in raw_val:
                if el is None:
                    reasons.append("NULL_VALUE")
                    continue
                if self._match_scalar(el, expected, reasons):
                    reasons.append("ARRAY_ELEMENT_MATCH")
                    return True
            return False

        return self._match_scalar(raw_val, expected, reasons)

    def _match_field_ref(
        self, lhs: Any, rhs: Any, ref: SigmaFieldReference, reasons: list[str]
    ) -> bool:
        lhs_vals = lhs if isinstance(lhs, list) else [lhs]
        rhs_vals = rhs if isinstance(rhs, list) else [rhs]
        for lv in lhs_vals:
            if lv is None:
                continue
            for rv in rhs_vals:
                if rv is None:
                    continue
                ls = str(lv).casefold()
                rs = str(rv).casefold()
                if ref.starts_with and ref.ends_with:
                    if rs in ls:
                        return True
                elif ref.starts_with:
                    if ls.startswith(rs):
                        return True
                elif ref.ends_with:
                    if ls.endswith(rs):
                        return True
                elif ls == rs:
                    return True
        return False

    def _eval_keyword_expr(
        self, expected: Any, event: dict[str, Any], reasons: list[str]
    ) -> bool:
        if isinstance(expected, SigmaExpansion):
            return any(self._eval_keyword_expr(sub, event, reasons) for sub in expected.values)
        scalars = _iter_keyword_scalars(event)
        for val in scalars:
            if self._match_scalar(val, expected, reasons, keyword_mode=True):
                reasons.append("KEYWORD_MATCH")
                return True
        return False

    def _match_scalar(
        self,
        actual: Any,
        expected: Any,
        reasons: list[str],
        *,
        keyword_mode: bool = False,
    ) -> bool:
        if isinstance(actual, dict):
            reasons.append("TYPE_MISMATCH")
            return False

        if isinstance(expected, SigmaCasedString):
            if isinstance(actual, bool):
                reasons.append("TYPE_MISMATCH")
                return False
            s_actual = str(actual)
            if s_actual == "":
                reasons.append("EMPTY_STRING")
            if keyword_mode and SpecialChars.WILDCARD_MULTI not in expected.s:
                return expected.to_plain() in s_actual
            pat = _sigma_string_to_regex(expected, case_sensitive=True)
            return pat.match(s_actual) is not None

        if isinstance(expected, SigmaString):
            if isinstance(actual, bool):
                plain = expected.to_plain().casefold()
                if not keyword_mode and plain in ("true", "false"):
                    reasons.append("BOOL_STRING_COERCION")
                    return (actual and plain == "true") or ((not actual) and plain == "false")
                if not keyword_mode:
                    reasons.append("TYPE_MISMATCH")
                    return False
            s_actual = str(actual)
            if s_actual == "":
                reasons.append("EMPTY_STRING")
            if keyword_mode:
                # Keyword string values perform case-insensitive substring/wildcard match
                if not any(isinstance(p, SpecialChars) for p in expected.s):
                    return expected.to_plain().casefold() in s_actual.casefold()
                pat = _sigma_string_to_regex(expected, case_sensitive=False, anchored=False)
                return pat.search(s_actual) is not None
            pat = _sigma_string_to_regex(expected, case_sensitive=False)
            # Use casefold equivalence check if no wildcards for full Unicode folding
            if not any(isinstance(p, SpecialChars) for p in expected.s):
                return s_actual.casefold() == expected.to_plain().casefold()
            return pat.match(s_actual) is not None

        if isinstance(expected, SigmaRegularExpression):
            if isinstance(actual, bool):
                reasons.append("TYPE_MISMATCH")
                return False
            flags = 0
            for flag in expected.flags:
                flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
            try:
                compiled = _compile_pcre_cached(str(expected.regexp), flags)
            except re.error as exc:
                raise _RegexError(str(exc)) from exc
            return compiled.search(str(actual)) is not None

        if isinstance(expected, SigmaNumber):
            if isinstance(actual, bool):
                reasons.append("TYPE_MISMATCH")
                return False
            if isinstance(actual, (int, float)):
                return actual == expected.number
            if isinstance(actual, str):
                try:
                    return float(actual) == float(expected.number) if "." in actual else int(actual) == expected.number
                except ValueError:
                    reasons.append("TYPE_MISMATCH")
                    return False
            reasons.append("TYPE_MISMATCH")
            return False

        if isinstance(expected, SigmaBool):
            if isinstance(actual, bool):
                return actual is expected.boolean
            reasons.append("TYPE_MISMATCH")
            return False

        if isinstance(expected, SigmaCompareExpression):
            if isinstance(actual, bool):
                reasons.append("TYPE_MISMATCH")
                return False
            if isinstance(actual, (int, float)):
                num = actual
            elif isinstance(actual, str):
                try:
                    num = float(actual) if "." in actual else int(actual)
                except ValueError:
                    reasons.append("TYPE_MISMATCH")
                    return False
            else:
                reasons.append("TYPE_MISMATCH")
                return False
            rhs = expected.number.number
            op_name = expected.op.name
            if op_name == "LT":
                return num < rhs
            if op_name == "LTE":
                return num <= rhs
            if op_name == "GT":
                return num > rhs
            if op_name == "GTE":
                return num >= rhs
            raise _UnsupportedConstructError(f"Unsupported compare op: {op_name}")

        if isinstance(expected, SigmaCIDRExpression):
            if not isinstance(actual, str):
                reasons.append("TYPE_MISMATCH")
                return False
            try:
                addr = ipaddress.ip_address(actual)
                net = ipaddress.ip_network(expected.cidr, strict=False)
                return addr in net
            except ValueError:
                reasons.append("TYPE_MISMATCH")
                return False

        raise _UnsupportedConstructError(f"Unsupported Sigma value type: {type(expected).__name__}")


class _UnsupportedConstructError(Exception):
    pass


class _RegexError(Exception):
    pass
