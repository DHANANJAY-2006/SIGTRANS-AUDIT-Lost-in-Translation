"""E3 Oracle Conformance, Property-Based, and Mutation Tests."""

from __future__ import annotations

import copy
import pytest
from hypothesis import given, settings, strategies as st

from sigtrans.oracle import ReferenceOracle

ORACLE = ReferenceOracle()


def _rule(detection_yaml: str) -> str:
    return f"""title: Conformance Test Rule
status: test
logsource:
  category: process_creation
  product: windows
detection:
{detection_yaml}
"""


# ---------------------------------------------------------------------------
# 1. Hand-checked Conformance Suite (null / missing / empty / array / type)
# ---------------------------------------------------------------------------

CONFORMANCE_CASES = [
    # Field equality & case-insensitivity
    (
        "exact_match_case_insensitive",
        "  sel:\n    Image: 'C:\\\\Windows\\\\System32\\\\cmd.exe'\n  condition: sel",
        {"Image": "c:\\windows\\system32\\CMD.EXE"},
        True,
        "MATCH",
    ),
    (
        "cased_modifier_rejects_wrong_case",
        "  sel:\n    User|cased: 'Admin'\n  condition: sel",
        {"User": "admin"},
        False,
        "NO_MATCH",
    ),
    (
        "cased_modifier_accepts_exact_case",
        "  sel:\n    User|cased: 'Admin'\n  condition: sel",
        {"User": "Admin"},
        True,
        "MATCH",
    ),
    # Null vs Missing vs Empty String vs Empty Array
    (
        "null_rule_matches_null_value",
        "  sel:\n    User: null\n  condition: sel",
        {"User": None},
        True,
        "NULL_VALUE",
    ),
    (
        "null_rule_matches_missing_field",
        "  sel:\n    User: null\n  condition: sel",
        {"Image": "cmd.exe"},
        True,
        "MISSING_FIELD",
    ),
    (
        "null_rule_rejects_empty_string",
        "  sel:\n    User: null\n  condition: sel",
        {"User": ""},
        False,
        "EMPTY_STRING",
    ),
    (
        "null_rule_rejects_empty_array",
        "  sel:\n    Tags: null\n  condition: sel",
        {"Tags": []},
        False,
        "EMPTY_ARRAY",
    ),
    (
        "empty_string_rule_matches_empty_string_only",
        "  sel:\n    User: ''\n  condition: sel",
        {"User": ""},
        True,
        "EMPTY_STRING",
    ),
    (
        "empty_string_rule_rejects_null",
        "  sel:\n    User: ''\n  condition: sel",
        {"User": None},
        False,
        "NULL_VALUE",
    ),
    (
        "empty_string_rule_rejects_missing",
        "  sel:\n    User: ''\n  condition: sel",
        {},
        False,
        "MISSING_FIELD",
    ),
    # Exists checks
    (
        "exists_true_on_present_value",
        "  sel:\n    User|exists: true\n  condition: sel",
        {"User": "bob"},
        True,
        "MATCH",
    ),
    (
        "exists_true_on_empty_string",
        "  sel:\n    User|exists: true\n  condition: sel",
        {"User": ""},
        True,
        "EMPTY_STRING",
    ),
    (
        "exists_true_false_on_null",
        "  sel:\n    User|exists: true\n  condition: sel",
        {"User": None},
        False,
        "NULL_VALUE",
    ),
    (
        "exists_true_false_on_missing",
        "  sel:\n    User|exists: true\n  condition: sel",
        {},
        False,
        "MISSING_FIELD",
    ),
    (
        "exists_false_on_missing",
        "  sel:\n    User|exists: false\n  condition: sel",
        {},
        True,
        "MISSING_FIELD",
    ),
    # Negation over missing/null fields (classical 2-valued intended semantics)
    (
        "not_filter_on_missing_field_still_alerts",
        "  sel:\n    Image: 'cmd.exe'\n  filter:\n    ParentImage: 'explorer.exe'\n  condition: sel and not filter",
        {"Image": "cmd.exe"},
        True,
        "MISSING_FIELD",
    ),
    (
        "not_filter_on_null_field_still_alerts",
        "  sel:\n    Image: 'cmd.exe'\n  filter:\n    ParentImage: 'explorer.exe'\n  condition: sel and not filter",
        {"Image": "cmd.exe", "ParentImage": None},
        True,
        "NULL_VALUE",
    ),
    (
        "not_filter_matching_field_suppresses",
        "  sel:\n    Image: 'cmd.exe'\n  filter:\n    ParentImage: 'explorer.exe'\n  condition: sel and not filter",
        {"Image": "cmd.exe", "ParentImage": "explorer.exe"},
        False,
        "NEGATION_APPLIED",
    ),
    # Array semantics
    (
        "array_existential_match",
        "  sel:\n    Tags|contains: 'admin'\n  condition: sel",
        {"Tags": ["user", "domain_admin", None]},
        True,
        "ARRAY_ELEMENT_MATCH",
    ),
    (
        "array_empty_no_match",
        "  sel:\n    Tags|contains: 'admin'\n  condition: sel",
        {"Tags": []},
        False,
        "EMPTY_ARRAY",
    ),
    (
        "array_contains_null_matches_null_rule",
        "  sel:\n    Tags: null\n  condition: sel",
        {"Tags": ["ok", None]},
        True,
        "ARRAY_ELEMENT_MATCH",
    ),
    # String modifiers & wildcards across newlines/slashes/spaces
    (
        "contains_across_newline",
        "  sel:\n    ScriptBlockText|contains: 'Invoke-Expression'\n  condition: sel",
        {"ScriptBlockText": "Write-Host 'hi'\nInvoke-Expression $cmd\nexit"},
        True,
        "MATCH",
    ),
    (
        "wildcard_spans_newline_and_backslash",
        "  sel:\n    CommandLine|contains|all:\n      - 'powershell*'\n      - 'enc'\n  condition: sel",
        {"CommandLine": "powershell.exe -nop\n -enc AAAA"},
        True,
        "MATCH",
    ),
    (
        "startswith_and_endswith",
        "  sel:\n    Image|startswith: 'C:\\\\Program'\n    Image|endswith: '\\\\tool.exe'\n  condition: sel",
        {"Image": "C:\\Program Files\\Vendor\\tool.exe"},
        True,
        "MATCH",
    ),
    (
        "windash_matches_slash_and_dash",
        "  sel:\n    CommandLine|windash|contains: '-encodedcommand'\n  condition: sel",
        {"CommandLine": "powershell.exe /encodedcommand AAAA"},
        True,
        "MATCH",
    ),
    # Regex modifiers & flags
    (
        "regex_case_sensitive_by_default",
        "  sel:\n    CommandLine|re: 'Invoke-[A-Z]+'\n  condition: sel",
        {"CommandLine": "invoke-expression"},
        False,
        "NO_MATCH",
    ),
    (
        "regex_i_flag_case_insensitive",
        "  sel:\n    CommandLine|re|i: 'Invoke-[a-z]+'\n  condition: sel",
        {"CommandLine": "invoke-expression"},
        True,
        "MATCH",
    ),
    # Numeric, boolean, CIDR, nested object, keyword, fieldref
    (
        "numeric_gte_and_bool_mismatch",
        "  sel:\n    DestinationPort|gte: 1024\n  condition: sel",
        {"DestinationPort": True},
        False,
        "TYPE_MISMATCH",
    ),
    (
        "bool_string_coercion_for_sysmon_initiated",
        "  sel:\n    Initiated: 'true'\n  condition: sel",
        {"Initiated": True},
        True,
        "BOOL_STRING_COERCION",
    ),
    (
        "numeric_gte_match",
        "  sel:\n    DestinationPort|gte: 1024\n  condition: sel",
        {"DestinationPort": 4444},
        True,
        "MATCH",
    ),
    (
        "cidr_match_and_non_ip_reject",
        "  sel:\n    DestinationIp|cidr: '10.0.0.0/8'\n  condition: sel",
        {"DestinationIp": "10.25.1.9"},
        True,
        "MATCH",
    ),
    (
        "cidr_type_mismatch",
        "  sel:\n    DestinationIp|cidr: '10.0.0.0/8'\n  condition: sel",
        {"DestinationIp": "not-an-ip"},
        False,
        "TYPE_MISMATCH",
    ),
    (
        "nested_object_access",
        "  sel:\n    ProcessMetadata.signed: true\n  condition: sel",
        {"ProcessMetadata": {"pid": 42, "signed": True}},
        True,
        "MATCH",
    ),
    (
        "keyword_search_matches_nested",
        "  kw:\n    - 'mimikatz'\n  condition: kw",
        {"CommandLine": "rundll32", "Tags": ["red", "MIMIKATZ_test"]},
        True,
        "KEYWORD_MATCH",
    ),
    (
        "keyword_search_with_wildcard",
        "  kw:\n    - 'mimi*test'\n  condition: kw",
        {"CommandLine": "run MIMIKATZ_test now"},
        True,
        "KEYWORD_MATCH",
    ),
    (
        "fieldref_match",
        "  sel:\n    Image|fieldref: ParentImage\n  condition: sel",
        {"Image": "C:\\a.exe", "ParentImage": "c:\\A.exe"},
        True,
        "MATCH",
    ),
    # 1 of / all of
    (
        "one_of_selection_pattern",
        "  sel_a:\n    EventID: 1\n  sel_b:\n    EventID: 4688\n  condition: 1 of sel_*",
        {"EventID": 4688},
        True,
        "MATCH",
    ),
    (
        "all_of_selection_pattern",
        "  sel_a:\n    EventID: 1\n  sel_b:\n    Image: 'cmd.exe'\n  condition: all of sel_*",
        {"EventID": 1, "Image": "powershell.exe"},
        False,
        "NO_MATCH",
    ),
]


@pytest.mark.parametrize("name,det_yaml,event,expected_match,expected_reason", CONFORMANCE_CASES)
def test_conformance_suite(name, det_yaml, event, expected_match, expected_reason):
    res = ORACLE.evaluate_yaml(_rule(det_yaml), event)
    assert res.matched is expected_match, f"{name}: got {res}"
    assert expected_reason in res.reason_codes, f"{name}: missing reason {expected_reason} in {res.reason_codes}"
    assert len(res.event_hash) == 64
    assert len(res.rule_hash) == 64
    assert len(res.ast_hash) == 64


def test_parse_error_and_regex_error_classification():
    bad_yaml = "not: [valid: sigma"
    res = ORACLE.evaluate_yaml(bad_yaml, {"Image": "cmd.exe"})
    assert res.status == "PARSE_ERROR"
    assert res.matched is None
    assert "PARSE_ERROR" in res.reason_codes


# ---------------------------------------------------------------------------
# 2. Property-Based Tests (Boolean algebra & determinism)
# ---------------------------------------------------------------------------


@given(
    cmd=st.one_of(st.none(), st.text(max_size=40)),
    ev_id=st.one_of(st.none(), st.integers(min_value=0, max_value=5000)),
    include_cmd=st.booleans(),
)
@settings(max_examples=80)
def test_boolean_complement_and_determinism(cmd, ev_id, include_cmd):
    ev = {"EventID": ev_id}
    if include_cmd:
        ev["CommandLine"] = cmd
    r_pos = _rule("  sel:\n    CommandLine|contains: 'abc'\n  condition: sel")
    r_neg = _rule("  sel:\n    CommandLine|contains: 'abc'\n  condition: not sel")
    res1 = ORACLE.evaluate_yaml(r_pos, ev)
    res2 = ORACLE.evaluate_yaml(r_pos, copy.deepcopy(ev))
    res_neg = ORACLE.evaluate_yaml(r_neg, ev)
    assert res1 == res2
    assert res1.matched is not None and res_neg.matched is not None
    assert res1.matched == (not res_neg.matched)


@given(
    a_present=st.booleans(),
    b_present=st.booleans(),
)
@settings(max_examples=40)
def test_all_modifier_vs_default_or_semantics(a_present, b_present):
    tokens = []
    if a_present:
        tokens.append("alpha")
    if b_present:
        tokens.append("beta")
    ev = {"CommandLine": " ".join(tokens)}
    r_or = _rule("  sel:\n    CommandLine|contains:\n      - 'alpha'\n      - 'beta'\n  condition: sel")
    r_all = _rule("  sel:\n    CommandLine|contains|all:\n      - 'alpha'\n      - 'beta'\n  condition: sel")
    assert ORACLE.evaluate_yaml(r_or, ev).matched == (a_present or b_present)
    assert ORACLE.evaluate_yaml(r_all, ev).matched == (a_present and b_present)


# ---------------------------------------------------------------------------
# 3. Mutation Tests (Confirm oracle is sensitive to intended semantic changes)
# ---------------------------------------------------------------------------


def test_mutation_sensitivity():
    base_event = {"Image": "C:\\Windows\\System32\\powershell.exe", "CommandLine": "powershell -enc AAAA", "EventID": 1}
    base_rule = _rule("  sel:\n    Image|endswith: '\\\\powershell.exe'\n    CommandLine|contains: '-enc'\n    EventID: 1\n  condition: sel")
    assert ORACLE.evaluate_yaml(base_rule, base_event).matched is True

    # Mutate condition: add negated filter matching EventID
    mut_rule_1 = _rule("  sel:\n    Image|endswith: '\\\\powershell.exe'\n    CommandLine|contains: '-enc'\n    EventID: 1\n  flt:\n    EventID: 1\n  condition: sel and not flt")
    assert ORACLE.evaluate_yaml(mut_rule_1, base_event).matched is False

    # Mutate event: remove field -> should flip to NO_MATCH
    mut_event_1 = {"Image": "C:\\Windows\\System32\\powershell.exe", "EventID": 1}
    assert ORACLE.evaluate_yaml(base_rule, mut_event_1).matched is False

    # Mutate modifier: endswith -> startswith
    mut_rule_2 = _rule("  sel:\n    Image|startswith: '\\\\powershell.exe'\n  condition: sel")
    assert ORACLE.evaluate_yaml(mut_rule_2, base_event).matched is False


def test_keyword_scan_ignores_harness_metadata():
    """Unfielded keyword patterns must not match non-payload event_id or event_ts."""
    rule_yml = _rule("  keywords:\n    - ':'\n  condition: keywords")
    ev = {"event_id": "ev:01", "event_ts": "2026-12-15T12:00:00Z", "CommandLine": "rsync foo bar"}
    assert ORACLE.evaluate_yaml(rule_yml, ev).matched is False
    ev_with_colon = {"event_id": "ev_02", "event_ts": "2026-12-15T12:00:00Z", "CommandLine": "rsync host:file"}
    assert ORACLE.evaluate_yaml(rule_yml, ev_with_colon).matched is True
