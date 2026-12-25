"""Unit and integration tests for E11 Defense Layer and Witness Minimizer."""

from __future__ import annotations

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.defense import verify_and_rewrite
from sigtrans.minimizer import minimize_witness
from sigtrans.oracle import ReferenceOracle


def test_safe_rule_has_no_false_alarms():
    yml = """title: Safe Simple Process Rule
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    Image|endswith: '\\cmd.exe'
    EventID: 1
  condition: sel
"""
    r = SigmaRule.from_yaml(yml)
    spl = SplunkBackend().convert_rule(r)[0]
    os_q = OpensearchLuceneBackend().convert_rule(r)[0]
    rep_spl = verify_and_rewrite(r, "splunk", spl, policy_mode="block")
    rep_os = verify_and_rewrite(r, "opensearch", os_q, policy_mode="block", assumed_mapping="strict_keyword")
    assert rep_spl.status == "SAFE"
    assert rep_os.status == "SAFE"


def test_sqlite_case_insensitive_rewrite_fixes_exact_eq():
    yml = """title: Exact Match Without Backslash
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    User: 'Admin'
  condition: sel
"""
    r = SigmaRule.from_yaml(yml)
    sql = sqliteBackend().convert_rule(r)[0]
    rep = verify_and_rewrite(r, "sqlite", sql, policy_mode="block")
    assert rep.status == "REWRITTEN"
    assert any(f.code == "W_SQLITE_EXACT_CASE_SENSITIVE" for f in rep.findings)
    assert any("LOWER(User)=LOWER('Admin')" in (rw.rewritten_query or "") for rw in rep.rewrites)


def test_opensearch_cidr_flagged_and_default_mapping_rewritten():
    yml = """title: CIDR Rule
logsource:
  product: windows
detection:
  sel:
    DestinationIp|cidr: '172.16.0.0/12'
    CommandLine|contains: '-enc'
  condition: sel
"""
    r = SigmaRule.from_yaml(yml)
    os_q = OpensearchLuceneBackend().convert_rule(r)[0]
    rep_def = verify_and_rewrite(r, "opensearch", os_q, policy_mode="warn", assumed_mapping="default_dynamic")
    codes = {f.code for f in rep_def.findings}
    assert "W_CIDR_LITERAL_ON_KEYWORD" in codes
    assert "W_OPENSEARCH_ANALYZER_TOKENIZATION" in codes
    rep_ip = verify_and_rewrite(r, "opensearch", os_q, policy_mode="block", assumed_mapping="strict_keyword")
    assert rep_ip.status == "SAFE"


def test_witness_minimizer_reduces_fields():
    yml = """title: Minimizer Test
logsource:
  product: windows
detection:
  sel:
    User: 'Admin'
  condition: sel
"""
    ev = {
        "event_id": "ev_min_1",
        "event_ts": "2026-12-15T12:00:00Z",
        "EventID": 1,
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "User": "admin",
        "Tags": ["a", "b"],
    }
    oracle = ReferenceOracle()
    # Simulated case-sensitive exact SQLite '=' bug
    w = minimize_witness(
        yml,
        ev,
        oracle,
        lambda e: e.get("User") == "Admin",
        engine_name="sqlite",
        engine_version="3.54.1",
        compiled_query="SELECT * FROM logs WHERE User='Admin'",
    )
    assert w is not None
    assert w["direction"] == "FALSE_NEGATIVE"
    assert set(w["minimal_canonical_event"].keys()) == {"event_id", "event_ts", "User"}


def test_splunk_null_and_in_rewrites_and_opensearch_d06_refusal():
    yml_null = """title: Splunk Null Rewrite
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    OriginalFileName: null
    CommandLine|contains: 'tunnel'
  condition: sel
"""
    r_null = SigmaRule.from_yaml(yml_null)
    spl_null = SplunkBackend().convert_rule(r_null)[0]
    rep_null = verify_and_rewrite(r_null, "splunk", spl_null, policy_mode="block")
    assert rep_null.status == "REWRITTEN"
    assert any(rw.rule_id == "R_SPLUNK_NULL_SAFE_MISSING" for rw in rep_null.rewrites)

    yml_re = """title: OpenSearch Case Regex Refusal
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|re: 'Invoke-Expression'
  condition: sel
"""
    r_re = SigmaRule.from_yaml(yml_re)
    os_re = OpensearchLuceneBackend().convert_rule(r_re)[0]
    rep_re = verify_and_rewrite(r_re, "opensearch", os_re, policy_mode="block")
    assert rep_re.status == "BLOCK"
    assert any(rw.action == "REFUSED_UNFAITHFUL" for rw in rep_re.rewrites)


def test_backtick_sqlite_eq_and_lucene_complexity_d05():
    from sigma.backends.sqlite import sqliteBackend
    yml_bt = """title: Backtick Dotted Field
logsource:
  category: cloud
detection:
  sel:
    userIdentity.type: 'AssumedRole'
  condition: sel
"""
    r_bt = SigmaRule.from_yaml(yml_bt)
    sql_bt = sqliteBackend().convert_rule(r_bt)[0]
    rep_bt = verify_and_rewrite(r_bt, "sqlite", sql_bt, policy_mode="block")
    assert rep_bt.status == "REWRITTEN"
    assert any("LOWER(`userIdentity.type`)=LOWER('AssumedRole')" in (rw.rewritten_query or "") for rw in rep_bt.rewrites)

    yml_comp = """title: Lucene Determinization Limit
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    ScriptBlockText|re: '(Copy-Item|cpi) .{2,128} -Destination x'
  condition: sel
"""
    r_c = SigmaRule.from_yaml(yml_comp)
    os_c = OpensearchLuceneBackend().convert_rule(r_c)[0]
    rep_c = verify_and_rewrite(r_c, "opensearch", os_c, policy_mode="block")
    assert rep_c.status == "BLOCK"
    assert any(f.code == "W_LUCENE_REGEX_COMPLEXITY" and f.severity == "HIGH" for f in rep_c.findings)
