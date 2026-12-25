"""E10 Regression Test Cases for Prepared Disclosures DISC-01 through DISC-06."""

from __future__ import annotations

from pathlib import Path

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.engines import SQLiteEngine
from sigtrans.oracle import ReferenceOracle


def test_disc01_sqlite_case_sensitive_eq_repro():
    yml = """title: DISC-01 Repro
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    OriginalFileName: 'ATTRIB.EXE'
  condition: sel
"""
    ev = {"event_id": "d1", "event_ts": "2026-12-16T00:00:00Z", "OriginalFileName": "attrib.exe"}
    assert ReferenceOracle().evaluate_yaml(yml, ev).matched is True
    sql = sqliteBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    assert "OriginalFileName='ATTRIB.EXE'" in sql
    sq = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq.reset_and_ingest([ev])
    res = sq.run_query(sql)
    sq.close()
    assert "d1" not in res.matched_ids


def test_disc02_opensearch_regex_complexity_and_normalizer():
    # OpenSearch 2.18.0 (Lucene 9.12.0) supports \s/\d on keyword fields, but wraps multi-quantifier
    # patterns in /.*(...).*/ (degrading silently to MatchNoDocsQuery) and lowercases case-sensitive regexes.
    yml = """title: DISC-02 Repro
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    ScriptBlockText|re: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)'
  condition: sel
"""
    q = OpensearchLuceneBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    assert ".{2,128}" in q and "/.*(" in q


def test_disc03_retracted_opensearch_cidr_requires_ip_mapping():
    """Verify pySigma CIDR query_string syntax works natively when mapped as type: ip."""
    yml = """title: Retracted DISC-03 Mapping Precondition
logsource:
  category: network_connection
  product: windows
detection:
  sel:
    DestinationIp|cidr: '172.16.0.0/12'
  condition: sel
"""
    q = OpensearchLuceneBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    assert "172.16.0.0\\/12" in q


def test_disc04_splunk_null_lowering_repro():
    yml = """title: DISC-04 Repro
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|endswith: '.exe tunnel'
  flt_null:
    OriginalFileName: null
  condition: sel and flt_null
"""
    spl = SplunkBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    assert "NOT OriginalFileName=*" in spl


def test_disc05_splunk_escaped_keyword_raw_rex():
    yml = """title: DISC-05 Repro
logsource:
  category: database
detection:
  keywords:
    - 'drop'
    - 'select \\*'
  condition: keywords
"""
    spl = SplunkBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    assert "| rex field=_raw" in spl and "select \\\\*" in spl


def test_disc06_sigma_spec_null_vs_empty_vs_bool():
    oracle = ReferenceOracle()
    yml_null = """title: DISC-06 Null
logsource:
  product: windows
detection:
  sel:
    User: null
  condition: sel
"""
    assert oracle.evaluate_yaml(yml_null, {"User": None}).matched is True
    assert oracle.evaluate_yaml(yml_null, {}).matched is True
    assert oracle.evaluate_yaml(yml_null, {"User": ""}).matched is False
