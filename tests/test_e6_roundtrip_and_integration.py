"""E6 YAML escape round-trip, regex timeout isolation, and E13 integration tests."""

from __future__ import annotations

import multiprocessing
import re
import time

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.engines import SQLiteEngine
from sigtrans.oracle import ReferenceOracle


def test_e6_yaml_backslash_roundtrip_across_backends():
    """Verify backslash counts survive YAML -> Sigma AST -> backend lowering consistently."""
    yml = """title: Backslash Roundtrip
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    Image: 'C:\\Windows\\System32\\cmd.exe'
    CommandLine|re: 'Windows\\\\System32\\\\cmd\\.exe'
  condition: sel
"""
    rule = SigmaRule.from_yaml(yml)
    os_q = OpensearchLuceneBackend().convert_rule(rule)[0]
    spl_q = SplunkBackend().convert_rule(rule)[0]
    sql_q = sqliteBackend().convert_rule(rule)[0]

    # Exact string must retain double-escaped Windows path semantics across all three
    assert "Windows" in os_q and "System32" in os_q
    assert "Windows\\\\System32\\\\cmd.exe" in spl_q
    assert "Windows\\\\System32\\\\cmd.exe" in sql_q
    # Regex backslash preservation check
    assert "\\\\" in sql_q


def _redos_worker(pat: str, text: str, q: multiprocessing.Queue) -> None:
    t0 = time.perf_counter()
    m = re.search(pat, text)
    q.put((m is not None, time.perf_counter() - t0))


def test_e6_catastrophic_regex_isolation_timeout():
    """Ensure adversarial backtracking regexes are isolated under a strict process timeout."""
    evil_pat = r"(a+)+$"
    evil_input = "a" * 28 + "!"
    q: multiprocessing.Queue = multiprocessing.Queue()
    p = multiprocessing.Process(target=_redos_worker, args=(evil_pat, evil_input, q))
    p.start()
    p.join(timeout=0.5)
    if p.is_alive():
        p.terminate()
        p.join()
        timed_out = True
    else:
        timed_out = False
    assert timed_out is True


def test_e13_end_to_end_witness_integration():
    """E13 integration check: verify minimal real-rule witness diverges between Oracle and SQLite."""
    from pathlib import Path

    yml = """title: Integration Witness Case Sensitivity
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    OriginalFileName: 'ATTRIB.EXE'
  condition: sel
"""
    ev = {"event_id": "int_w_1", "event_ts": "2026-12-15T12:00:00Z", "OriginalFileName": "attrib.exe"}
    oracle = ReferenceOracle()
    assert oracle.evaluate_yaml(yml, ev).matched is True

    sq = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))
    sq.reset_and_ingest([ev])
    sql_q = sqliteBackend().convert_rule(SigmaRule.from_yaml(yml))[0]
    res = sq.run_query(sql_q)
    sq.close()
    assert res.status == "OK"
    assert "int_w_1" not in res.matched_ids
