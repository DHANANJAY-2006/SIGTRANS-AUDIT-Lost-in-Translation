"""E11 Defense Layer: Static Verifier, Counterexample Witness Generator, and Bounded Rewriter.

Important claim discipline (Section 28):
- Rewrites are explicitly labeled *bounded rewrites* with stated preconditions,
  applicable engines, invariants preserved, and refusal cases where faithful
  translation cannot be guaranteed.
- CI modes: report | warn | block.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaCIDRExpression,
    SigmaCasedString,
    SigmaFieldReference,
    SigmaNull,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from sigtrans.corpus import FIXED_TS


@lru_cache(maxsize=1)
def _schema_boolean_fields() -> frozenset[str]:
    """Load boolean field names dynamically from the frozen canonical schema."""
    schema_path = Path("schema/canonical_schema_v1.json")
    if not schema_path.exists():
        return frozenset({"Initiated"})
    fields = json.loads(schema_path.read_text(encoding="utf-8")).get("fields", {})
    return frozenset(k for k, v in fields.items() if isinstance(v, dict) and v.get("type") == "boolean")


_SPLUNK_MAJOR_BREAKER_IN_RE = re.compile(r"\*[-/:=\\,;][A-Za-z0-9_]{2,}\*[A-Za-z0-9_]{2,}")


@dataclass(frozen=True)
class WarningFinding:
    code: str
    severity: str  # HIGH | MEDIUM | LOW
    field: str | None
    message: str
    counterexample_event: dict[str, Any] | None = None


@dataclass(frozen=True)
class BoundedRewrite:
    rule_id: str
    engine: str
    preconditions: str
    invariants_preserved: str
    original_query: str
    rewritten_query: str | None  # None when refused (faithful translation impossible)
    action: str  # REWRITTEN | REFUSED_UNFAITHFUL


@dataclass
class VerificationReport:
    rule_title: str
    engine: str
    policy_mode: str
    status: str  # SAFE | WARN | REWRITTEN | BLOCK
    findings: list[WarningFinding] = field(default_factory=list)
    rewrites: list[BoundedRewrite] = field(default_factory=list)
    mitigated_findings: set[tuple[str, str | None]] = field(default_factory=set)


def _walk_ast(node: Any, in_not: bool = False):
    if isinstance(node, (ConditionAND, ConditionOR)):
        for a in node.args:
            yield from _walk_ast(a, in_not)
    elif isinstance(node, ConditionNOT):
        for a in node.args:
            yield from _walk_ast(a, True)
    elif isinstance(node, ConditionFieldEqualsValueExpression):
        yield ("FIELD", node.field, node.value, in_not)
    elif isinstance(node, ConditionValueExpression):
        yield ("KEYWORD", None, node.value, in_not)


def verify_and_rewrite(
    rule: SigmaRule,
    engine: str,
    compiled_query: str,
    *,
    policy_mode: str = "warn",
    assumed_mapping: str = "strict_keyword",
) -> VerificationReport:
    """Inspect a (SigmaRule, engine, compiled_query) pair for silent semantic risks."""
    findings: list[WarningFinding] = []
    rewrites: list[BoundedRewrite] = []
    current_query = compiled_query

    if not rule.detection or not rule.detection.parsed_condition:
        return VerificationReport(rule.title, engine, policy_mode, "BLOCK")

    ast = rule.detection.parsed_condition[0].parsed
    seen_codes: set[tuple[str, str | None]] = set()
    mitigated_high_findings: set[tuple[str, str | None]] = set()
    schema_bool_fields = _schema_boolean_fields()

    def add_finding(code: str, sev: str, fld: str | None, msg: str, ce: dict[str, Any] | None = None) -> None:
        key = (code, fld)
        if key not in seen_codes:
            seen_codes.add(key)
            findings.append(WarningFinding(code, sev, fld, msg, ce))

    if engine == "splunk" and "| rex field=_raw" in current_query:
        add_finding(
            "W_SPLUNK_KEYWORD_RAW_REX",
            "HIGH",
            "_raw",
            "Splunk backend emitted '| rex field=_raw' for keyword/wildcard rule, which depends on raw JSON serialization and escaping.",
        )
    if engine == "splunk" and ("| rex field=" in current_query or "| regex " in current_query) and ".*" in current_query and "(?s)" not in current_query:
        add_finding(
            "W_REGEX_DOT_NEWLINE",
            "MEDIUM",
            None,
            "Splunk '| rex'/'| regex' compiles wildcard '.*' as regex dot without (?s), excluding newline characters.",
        )

    for kind, fld, val, in_not in _walk_ast(ast):
        if kind == "KEYWORD":
            if isinstance(val, SigmaRegularExpression) and engine == "splunk":
                add_finding(
                    "W_SPLUNK_KEYWORD_RAW_REX",
                    "HIGH",
                    "_raw",
                    "Keyword |re compiles to Splunk '| rex field=_raw' which depends on raw JSON formatting rather than canonical field values.",
                )
            elif engine in ("splunk", "opensearch"):
                add_finding(
                    "W_KEYWORD_TOKEN_BOUNDARY",
                    "MEDIUM",
                    "_raw",
                    f"Fieldless keyword rule on {engine} uses token-boundary/unfielded search rather than Sigma substring semantics.",
                )
            continue

        # 1. Negated filter containing null checks (Splunk null-is-present & SQLite NULL issues)
        if in_not and isinstance(val, SigmaNull):
            ce = {"event_id": "ce_neg_null", "event_ts": FIXED_TS, fld: None}
            if engine == "splunk":
                add_finding(
                    "W_SPLUNK_NEGATED_NULL_MATCH",
                    "HIGH",
                    fld,
                    f"Splunk 'NOT NOT {fld}=*' / negated '{fld}: null' treats JSON null as present.",
                    ce,
                )
                rewritten = re.sub(
                    rf"\bNOT\s+NOT\s+{re.escape(fld or '')}=\*",
                    f"({fld}=* AND {fld}!=\"null\")",
                    current_query,
                )
                if rewritten == current_query:
                    # Nested negation such as NOT (... OR NOT Field=*)
                    rewritten = re.sub(
                        rf"\bNOT\s+{re.escape(fld or '')}=\*",
                        f"(NOT {fld}=* OR {fld}=\"null\")",
                        current_query,
                    )
                if rewritten != current_query:
                    rewrites.append(
                        BoundedRewrite(
                            rule_id="R_SPLUNK_NULL_SAFE_PRESENCE",
                            engine=engine,
                            preconditions="JSON-ingested Splunk sourcetype where null may index as value.",
                            invariants_preserved="Explicitly handles JSON null literal in negated presence filter.",
                            original_query=current_query,
                            rewritten_query=rewritten,
                            action="REWRITTEN",
                        )
                    )
                    mitigated_high_findings.add(("W_SPLUNK_NEGATED_NULL_MATCH", fld))
                    current_query = rewritten

        # 2. Explicit positive null check (Field: null -> NOT Field=*)
        if not in_not and isinstance(val, SigmaNull):
            ce = {"event_id": "ce_null", "event_ts": FIXED_TS, fld: None}
            if engine == "splunk":
                add_finding(
                    "W_SPLUNK_NULL_PRESENCE",
                    "HIGH",
                    fld,
                    f"Splunk 'NOT {fld}=*' fails when JSON '{fld}' is explicitly null under INDEXED_EXTRACTIONS=json.",
                    ce,
                )
                rewritten = re.sub(
                    rf"(?<!NOT\s)\bNOT\s+{re.escape(fld or '')}=\*",
                    f"(NOT {fld}=* OR {fld}=\"null\")",
                    current_query,
                )
                if rewritten != current_query:
                    rewrites.append(
                        BoundedRewrite(
                            rule_id="R_SPLUNK_NULL_SAFE_MISSING",
                            engine=engine,
                            preconditions="JSON-ingested Splunk sourcetype where null indexes as Field=*.",
                            invariants_preserved="Includes explicit JSON null alongside missing fields.",
                            original_query=current_query,
                            rewritten_query=rewritten,
                            action="REWRITTEN",
                        )
                    )
                    mitigated_high_findings.add(("W_SPLUNK_NULL_PRESENCE", fld))
                    current_query = rewritten

        # 3. Negation in SQLite without COALESCE guard
        if in_not and engine == "sqlite" and "COALESCE" not in current_query:
            ce = {"event_id": "ce_neg_sql", "event_ts": FIXED_TS, "EventID": 1}
            add_finding(
                "W_SQLITE_NEGATION_THREE_VALUED",
                "HIGH",
                fld,
                f"SQLite negation on '{fld}' without COALESCE evaluates NULL to UNKNOWN.",
                ce,
            )
            rewritten = re.sub(
                rf"NOT\s*\(({re.escape(fld or '')}[^)]+)\)",
                r"NOT COALESCE((\1), 0)",
                current_query,
            )
            if rewritten != current_query:
                rewrites.append(
                    BoundedRewrite(
                        rule_id="R_SQLITE_NULL_SAFE_NEG",
                        engine=engine,
                        preconditions="Flat schema table; classical 2-valued Sigma NOT intended.",
                        invariants_preserved="Missing/null negated field evaluates to NOT(False)=True.",
                        original_query=current_query,
                        rewritten_query=rewritten,
                        action="REWRITTEN",
                    )
                )
                mitigated_high_findings.add(("W_SQLITE_NEGATION_THREE_VALUED", fld))
                current_query = rewritten

        # 4. Splunk IN (...) multi-wildcard major-breaker boundary hazard
        if engine == "splunk" and isinstance(val, SigmaString):
            if val.s.count(SpecialChars.WILDCARD_MULTI) >= 2 and f"{fld} IN (" in current_query:
                in_match = re.search(rf"\b{re.escape(fld or '')}\s+IN\s*\(([^)]+)\)", current_query)
                if in_match and any(_SPLUNK_MAJOR_BREAKER_IN_RE.search(it) for it in re.findall(r'"([^"]*)"', in_match.group(1))):
                    ce = {"event_id": "ce_spl_in", "event_ts": FIXED_TS, fld: "flag -Properties Target"}
                    add_finding(
                        "W_SPLUNK_IN_MULTI_WILDCARD",
                        "MEDIUM",
                        fld,
                        f"Splunk '{fld} IN (...)' crosses major-breaker delimiters between multi-character wildcard tokens.",
                        ce,
                    )
                    items = re.findall(r'"([^"]*)"', in_match.group(1))
                    if items:
                        or_expr = "(" + " OR ".join(f'{fld}="{it}"' for it in items) + ")"
                        rewritten = current_query[:in_match.start()] + or_expr + current_query[in_match.end():]
                        rewrites.append(
                            BoundedRewrite(
                                rule_id="R_SPLUNK_IN_TO_OR",
                                engine=engine,
                                preconditions="Multi-wildcard Splunk IN list crossing major-breaker delimiters.",
                                invariants_preserved="Expands IN list to explicit OR equality clauses avoiding IN-wildcard pruning.",
                                original_query=current_query,
                                rewritten_query=rewritten,
                                action="REWRITTEN",
                            )
                        )
                        current_query = rewritten

        # 5. Array null semantics
        if fld in ("Tags", "CommandArgs") and isinstance(val, SigmaNull):
            add_finding(
                "W_ARRAY_NULL_SEMANTICS",
                "HIGH",
                fld,
                f"Null check on array-valued field '{fld}' diverges across engines for [] vs [null].",
            )

        # 5b. Non-ASCII case-variant literals in SQLite LIKE/LOWER or Splunk (ASCII-only folding without ICU)
        if engine in ("sqlite", "splunk") and isinstance(val, SigmaString) and not isinstance(val, SigmaCasedString):
            plain_u = val.to_plain()
            if any(ord(ch) > 127 and ch.lower() != ch.upper() for ch in plain_u):
                add_finding(
                    "W_SQLITE_EXACT_CASE_SENSITIVE" if engine == "sqlite" else "W_KEYWORD_TOKEN_BOUNDARY",
                    "MEDIUM",
                    fld,
                    f"Non-ASCII case-variant literal on '{fld}' exceeds ASCII-only casefolding in {engine}.",
                )

        # 6. SQLite exact '=' is case-sensitive when no backslash/wildcard triggers LIKE;
        #    also handle boolean-string ('true'/'false') against integer 1/0 columns
        if engine == "sqlite" and isinstance(val, SigmaString) and not isinstance(val, SigmaCasedString):
            if not any(isinstance(p, SpecialChars) for p in val.s):
                plain = val.to_plain()
                fld_s = fld or ""
                esc_fld = re.escape(fld_s)
                # Handle both unquoted columns and backtick-quoted columns (e.g. dotted/hyphenated cloud/proxy fields)
                pat_eq = re.compile(rf"(?:`{esc_fld}`|(?<![A-Za-z0-9_`.]){esc_fld})='([^']*)'")
                sql_col = f"`{fld_s}`" if ("`" + fld_s + "`") in current_query else fld_s
                if pat_eq.search(current_query):
                    ce = {"event_id": "ce_case", "event_ts": FIXED_TS, fld: plain.upper()}
                    add_finding(
                        "W_SQLITE_EXACT_CASE_SENSITIVE",
                        "HIGH",
                        fld,
                        f"SQLite '=' on '{fld}' is case-sensitive (and mismatches integer booleans), whereas Sigma default strings are case-insensitive.",
                        ce,
                    )
                    if plain.lower() in ("true", "false") and fld in schema_bool_fields:
                        num_val = "1" if plain.lower() == "true" else "0"
                        rewritten = pat_eq.sub(
                            rf"({sql_col}={num_val} OR LOWER({sql_col})=LOWER('\1'))",
                            current_query,
                        )
                        rid = "R_SQLITE_BOOL_AND_CASE_EQ"
                    else:
                        rewritten = pat_eq.sub(
                            rf"LOWER({sql_col})=LOWER('\1')",
                            current_query,
                        )
                        rid = "R_SQLITE_CASE_INSENSITIVE_EQ"
                    rewrites.append(
                        BoundedRewrite(
                            rule_id=rid,
                            engine=engine,
                            preconditions="ASCII case-insensitive SigmaString without |cased modifier.",
                            invariants_preserved="Matches ASCII case variants (and 1/0 boolean flags) faithfully in SQLite.",
                            original_query=current_query,
                            rewritten_query=rewritten,
                            action="REWRITTEN",
                        )
                    )
                    mitigated_high_findings.add(("W_SQLITE_EXACT_CASE_SENSITIVE", fld))
                    current_query = rewritten

        # 7. OpenSearch analyzer tokenization when default dynamic mapping is possible
        if engine == "opensearch" and assumed_mapping == "default_dynamic" and isinstance(val, SigmaString):
            if fld in ("CommandLine", "ParentCommandLine", "ScriptBlockText", "Description", "c_uri"):
                ce = {"event_id": "ce_tok", "event_ts": FIXED_TS, fld: f"proc {val.to_plain()}"}
                add_finding(
                    "W_OPENSEARCH_ANALYZER_TOKENIZATION",
                    "HIGH",
                    fld,
                    f"Query targets analyzed text field '{fld}' without '.keyword' subfield.",
                    ce,
                )
                rewritten = re.sub(rf"\b{re.escape(fld)}:", f"{fld}.keyword:", current_query)
                if rewritten != current_query:
                    rewrites.append(
                        BoundedRewrite(
                            rule_id="R_OPENSEARCH_EXPLICIT_KEYWORD",
                            engine=engine,
                            preconditions="Default dynamic OpenSearch mapping where '<field>.keyword' exists.",
                            invariants_preserved="Preserves exact characters, slashes, hyphens, and wildcards.",
                            original_query=current_query,
                            rewritten_query=rewritten,
                            action="REWRITTEN",
                        )
                    )
                    mitigated_high_findings.add(("W_OPENSEARCH_ANALYZER_TOKENIZATION", fld))
                    current_query = rewritten

        # 8. Regex dialect & escaping & case-normalizer hazards
        if isinstance(val, SigmaRegularExpression):
            pat = str(val.regexp)
            ce = {"event_id": "ce_re", "event_ts": FIXED_TS, fld: "line1\nline2"}
            if engine == "opensearch":
                if re.search(r"\{[0-9]+,\s*(?:[2-9][0-9]|[1-9][0-9]{2,})\}|(?<!\\)(?:\\\\)*\\b", pat):
                    add_finding(
                        "W_LUCENE_REGEX_COMPLEXITY",
                        "HIGH",
                        fld,
                        f"Lucene RegExp on '{fld}' hits bounded-quantifier determinization limits (>10,000 states -> MatchNoDocsQuery) or unsupported '\\b'.",
                        ce,
                    )
                    rewrites.append(
                        BoundedRewrite(
                            rule_id="R_REFUSE_UNFAITHFUL",
                            engine=engine,
                            preconditions="Lucene RegExp rejects \\b and silently degrades complex bounded quantifiers to MatchNoDocsQuery.",
                            invariants_preserved="Refuse silent false negatives; simplify bounded quantifiers or use substring predicates.",
                            original_query=current_query,
                            rewritten_query=None,
                            action="REFUSED_UNFAITHFUL",
                        )
                    )
                elif assumed_mapping == "default_dynamic" and re.search(r"(?<!\\)(?:\\\\)*\\[sdwSDW]", pat):
                    add_finding(
                        "W_LUCENE_REGEX_COMPLEXITY",
                        "MEDIUM",
                        fld,
                        f"Analyzed text field '{fld}' strips delimiters before matching PCRE shorthands (\\s, \\d, \\w) cleanly on OpenSearch.",
                        ce,
                    )
                if any(ch.isupper() for ch in pat) and SigmaRegularExpressionFlag.IGNORECASE not in val.flags:
                    add_finding(
                        "W_OPENSEARCH_CASE_REGEX_VS_NORMALIZER",
                        "HIGH",
                        fld,
                        f"Case-sensitive regex on '{fld}' interacts with lowercase normalizers (dropping matches or false-matching mixed case).",
                        ce,
                    )
                    rewrites.append(
                        BoundedRewrite(
                            rule_id="R_REFUSE_UNFAITHFUL",
                            engine=engine,
                            preconditions="Requires normalizer-free raw subfield (absent in strict keyword+lowercase schema).",
                            invariants_preserved="Refuses case-normalizer regex divergence.",
                            original_query=current_query,
                            rewritten_query=None,
                            action="REFUSED_UNFAITHFUL",
                        )
                    )
            if engine == "splunk" and "\\\\" in pat:
                add_finding(
                    "W_SPLUNK_REX_BACKSLASH",
                    "HIGH",
                    fld,
                    f"Splunk '| regex'/'| rex' backslash escaping on '{fld}' may diverge on Windows paths or variables.",
                    ce,
                )
            if ".*" in pat and SigmaRegularExpressionFlag.DOTALL not in val.flags:
                sev = "HIGH" if engine == "opensearch" else "MEDIUM"
                add_finding(
                    "W_REGEX_DOT_NEWLINE",
                    sev,
                    fld,
                    f"Regex '.*' on '{fld}' differs on '\\n' between Lucene (matches \\n) and PCRE/RE2/Python (excludes \\n unless (?s)).",
                    ce,
                )

        # 9. CIDR mapping precondition / SQLite prefix approximation
        if isinstance(val, SigmaCIDRExpression):
            net = ipaddress.ip_network(val.cidr, strict=False)
            sample_ip = str(net.network_address + 1 if net.num_addresses > 2 else net.network_address)
            ce = {"event_id": "ce_cidr", "event_ts": FIXED_TS, fld: sample_ip}
            schema_ip_fields = frozenset({"DestinationIp", "SourceIp"})
            if engine == "opensearch" and (assumed_mapping == "default_dynamic" or fld not in schema_ip_fields):
                add_finding(
                    "W_CIDR_LITERAL_ON_KEYWORD",
                    "HIGH",
                    fld,
                    f"OpenSearch query_string CIDR '{val.cidr}' on non-ip '{fld}' ({assumed_mapping}) requires explicit 'type: ip' mapping (with ignore_malformed: true).",
                    ce,
                )
                rewrites.append(
                    BoundedRewrite(
                        rule_id="R_REQUIRE_IP_MAPPING",
                        engine=engine,
                        preconditions="Requires OpenSearch field mapped as type 'ip' with ignore_malformed: true; fails on text/keyword fields.",
                        invariants_preserved="Native OpenSearch query_string CIDR semantics require an ip-typed index mapping.",
                        original_query=current_query,
                        rewritten_query=None,
                        action="REFUSED_UNFAITHFUL",
                    )
                )
            elif engine == "sqlite" and net.prefixlen not in (8, 16, 24, 32):
                add_finding(
                    "W_CIDR_PREFIX_APPROX",
                    "MEDIUM",
                    fld,
                    f"SQLite CIDR '{val.cidr}' uses LIKE prefix expansion which can match malformed IP strings.",
                    ce,
                )

        # 10. Field reference
        if isinstance(val, SigmaFieldReference):
            add_finding(
                "W_FIELDREF_UNSUPPORTED",
                "HIGH",
                fld,
                f"Cross-field reference '{fld}|fieldref:{val.field}' lacks uniform cross-engine support.",
            )
            if engine in ("opensearch", "sqlite"):
                rewrites.append(
                    BoundedRewrite(
                        rule_id="R_REFUSE_UNFAITHFUL",
                        engine=engine,
                        preconditions="Backend lacks cross-field equality operator in target query dialect.",
                        invariants_preserved="Explicit block instead of silent compile/semantic mismatch.",
                        original_query=current_query,
                        rewritten_query=None,
                        action="REFUSED_UNFAITHFUL",
                    )
                )

    unresolved_high = sum(
        1 for f in findings if f.severity == "HIGH" and (f.code, f.field) not in mitigated_high_findings
    )
    has_refusal = any(r.action == "REFUSED_UNFAITHFUL" for r in rewrites)
    has_rewrite = any(r.action == "REWRITTEN" for r in rewrites)

    if not findings:
        status = "SAFE"
    elif policy_mode == "block" and (unresolved_high > 0 or has_refusal):
        status = "BLOCK"
    elif policy_mode == "block" and has_rewrite:
        status = "REWRITTEN"
    else:
        status = "WARN"

    return VerificationReport(
        rule_title=rule.title,
        engine=engine,
        policy_mode=policy_mode,
        status=status,
        findings=findings,
        rewrites=rewrites,
        mitigated_findings=mitigated_high_findings,
    )
