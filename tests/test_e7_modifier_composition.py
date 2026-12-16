"""E7 Modifier Composition, Windash Variants, CIDR Boundaries, and Base64 Tests."""

from __future__ import annotations

import pytest
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.engines import SQLiteEngine
from sigtrans.oracle import ReferenceOracle

ORACLE = ReferenceOracle()


def _mk_rule(det_yaml: str) -> str:
    return f"""title: E7 Test
status: test
logsource:
  category: process_creation
  product: windows
detection:
{det_yaml}
"""


@pytest.mark.parametrize("dash", ["-", "/", "\u2013", "\u2014", "\u2015"])
def test_e7_windash_all_five_variants(dash):
    yml = _mk_rule("  sel:\n    CommandLine|windash|contains: '-EncodedCommand'\n  condition: sel")
    ev = {"CommandLine": f"powershell.exe {dash}EncodedCommand AAAA"}
    assert ORACLE.evaluate_yaml(yml, ev).matched is True


def test_e7_composition_order_windash_contains_all_vs_contains_windash_all():
    y1 = _mk_rule("  sel:\n    CommandLine|windash|contains|all:\n      - '-NoP'\n      - '-Enc'\n  condition: sel")
    y2 = _mk_rule("  sel:\n    CommandLine|contains|windash|all:\n      - '-NoP'\n      - '-Enc'\n  condition: sel")
    ev = {"CommandLine": "powershell.exe /NoP \u2013Enc AAAA"}
    assert ORACLE.evaluate_yaml(y1, ev).matched is True
    assert ORACLE.evaluate_yaml(y2, ev).matched is True


def test_e7_cidr_non_octet_boundaries_and_sqlite_malformed_ip_fp():
    from pathlib import Path

    yml = _mk_rule("  sel:\n    DestinationIp|cidr: '172.16.0.0/12'\n  condition: sel")
    assert ORACLE.evaluate_yaml(yml, {"DestinationIp": "172.16.0.1"}).matched is True
    assert ORACLE.evaluate_yaml(yml, {"DestinationIp": "172.31.255.254"}).matched is True
    assert ORACLE.evaluate_yaml(yml, {"DestinationIp": "172.32.0.1"}).matched is False
    # Malformed IP string must be rejected by Oracle, yet SQLite LIKE prefix '172.16.%' false-positives!
    bad_ev = {"event_id": "bad_ip", "event_ts": "2026-12-16T00:00:00Z", "DestinationIp": "172.16.999.1"}
    assert ORACLE.evaluate_yaml(yml, bad_ev).matched is False

    sq = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq.reset_and_ingest([bad_ev])
    sql_q = sqliteBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    res = sq.run_query(sql_q)
    sq.close()
    assert "bad_ip" in res.matched_ids


def test_e7_base64_contains_and_regex_flag_combinations():
    yml_b64 = _mk_rule("  sel:\n    CommandLine|base64|contains: 'Invoke-Expression'\n  condition: sel")
    ev_b64 = {"CommandLine": "powershell -enc SW52b2tlLUV4cHJlc3Npb24="}
    assert ORACLE.evaluate_yaml(yml_b64, ev_b64).matched is True

    # Ensure all three backends compile base64|contains cleanly
    r = SigmaRule.from_yaml(yml_b64)
    assert OpensearchLuceneBackend().convert_rule(r)
    assert SplunkBackend().convert_rule(r)
    assert sqliteBackend().convert_rule(r)

    yml_flags = _mk_rule("  sel:\n    ScriptBlockText|re|i|m|s: '^write-host.*invoke'\n  condition: sel")
    assert ORACLE.evaluate_yaml(yml_flags, {"ScriptBlockText": "WRITE-HOST 1\nINVOKE-EXPR"}).matched is True
