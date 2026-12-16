"""E0 Engine Adapters for OpenSearch, Splunk Enterprise, and SQLite.

All adapters enforce:
- Frozen canonical schema mapping
- Exact ingest count parity before any query runs
- Provenance capture (engine version, query string, raw error, latency_ms)
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opensearchpy import OpenSearch, helpers as os_helpers
import splunklib.client as splunk_client
import splunklib.results as splunk_results


@dataclass(frozen=True)
class EngineQueryResult:
    engine: str
    engine_version: str
    query: str
    status: str  # OK | ENGINE_ERROR | TIMEOUT
    matched_ids: frozenset[str]
    latency_ms: float
    error: str = ""


def _sqlite_regexp(pattern: str | None, value: Any) -> int:
    if pattern is None or value is None:
        return 0
    try:
        return 1 if re.search(pattern, str(value)) is not None else 0
    except re.error:
        return 0


class SQLiteEngine:
    """Deterministic local SQLite evaluator matching pySigma-backend-sqlite."""

    def __init__(self, schema_sql_path: Path, db_path: str = ":memory:") -> None:
        self.name = "sqlite"
        self.conn = sqlite3.connect(db_path)
        self.conn.create_function("REGEXP", 2, _sqlite_regexp)
        self.version = sqlite3.sqlite_version
        self.schema_sql = schema_sql_path.read_text(encoding="utf-8")
        self._columns = [
            "event_id", "event_ts", "EventID", "Initiated", "DestinationPort",
            "Image", "ParentImage", "OriginalFileName", "TargetObject", "TargetFilename",
            "Details", "ImageLoaded", "SourceImage", "TargetImage", "ImagePath",
            "User", "IntegrityLevel", "Provider_Name", "DestinationIp", "SourceIp",
            "QueryName", "Hashes", "PipeName", "Product", "ServiceFileName",
            "Company", "CurrentDirectory", "ParentUser", "GrantedAccess",
            "CallTrace", "DestinationHostname", "ServiceName", "Signed",
            "SourcePort", "a0", "a1", "type",
            "CommandLine", "ParentCommandLine", "ScriptBlockText", "Description",
            "c_uri", "cs_method", "Tags", "CommandArgs", "ProcessMetadata",
        ]

    def reset_and_ingest(self, events: list[dict[str, Any]]) -> int:
        self.conn.executescript(self.schema_sql)
        cols_with_raw = [*self._columns, "_raw_json"]
        placeholders = ",".join("?" for _ in cols_with_raw)
        sql = f"INSERT INTO logs ({','.join(cols_with_raw)}) VALUES ({placeholders})"
        rows = []
        for ev in events:
            row = []
            for col in self._columns:
                val = ev.get(col, None)
                if isinstance(val, (list, dict)):
                    row.append(json.dumps(val, ensure_ascii=False))
                elif isinstance(val, bool):
                    row.append(1 if val else 0)
                else:
                    row.append(val)
            row.append(json.dumps(ev, sort_keys=True, ensure_ascii=False))
            rows.append(tuple(row))
        self.conn.executemany(sql, rows)
        self.conn.commit()
        return self.count()

    def count(self) -> int:
        cur = self.conn.execute("SELECT COUNT(*) FROM logs")
        return int(cur.fetchone()[0])

    def run_query(self, sql_query: str) -> EngineQueryResult:
        t0 = time.perf_counter()
        try:
            cur = self.conn.execute(sql_query)
            col_names = [d[0] for d in cur.description] if cur.description else []
            idx = col_names.index("event_id") if "event_id" in col_names else 0
            matched = frozenset(str(r[idx]) for r in cur.fetchall())
            dt = (time.perf_counter() - t0) * 1000.0
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=sql_query,
                status="OK",
                matched_ids=matched,
                latency_ms=dt,
            )
        except Exception as exc:
            dt = (time.perf_counter() - t0) * 1000.0
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=sql_query,
                status="ENGINE_ERROR",
                matched_ids=frozenset(),
                latency_ms=dt,
                error=f"{type(exc).__name__}: {exc}",
            )

    def close(self) -> None:
        self.conn.close()


class OpenSearchEngine:
    """OpenSearch adapter over localhost:9200 with strict or dynamic index mappings."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9200,
        index_name: str = "sigtrans_strict_v1",
        mapping_path: Path | None = None,
    ) -> None:
        self.name = "opensearch"
        self.client = OpenSearch(hosts=[{"host": host, "port": port}], use_ssl=False, timeout=30)
        info = self.client.info()
        self.version = f"{info['version']['number']} (lucene {info['version']['lucene_version']})"
        self.index_name = index_name
        self.mapping = json.loads(mapping_path.read_text(encoding="utf-8")) if mapping_path else None

    def reset_and_ingest(self, events: list[dict[str, Any]]) -> int:
        # Remove other sigtrans_* indexes when resetting so single-node 8GB RAM stays free
        for existing in list(self.client.indices.get_alias(index="sigtrans_*").keys()):
            if existing != self.index_name:
                self.client.indices.delete(index=existing, ignore=[400, 404])
        if self.client.indices.exists(index=self.index_name):
            self.client.indices.delete(index=self.index_name)
        if self.mapping is not None:
            self.client.indices.create(index=self.index_name, body=self.mapping)
        else:
            self.client.indices.create(index=self.index_name)

        actions = [
            {
                "_index": self.index_name,
                "_id": ev["event_id"],
                "_source": ev,
            }
            for ev in events
        ]
        os_helpers.bulk(self.client, actions, refresh="wait_for")
        self.client.indices.refresh(index=self.index_name)
        return self.count()

    def count(self) -> int:
        res = self.client.count(index=self.index_name)
        return int(res["count"])

    def run_dsl_query(self, dsl_body: dict[str, Any], size: int = 10000) -> EngineQueryResult:
        body = dict(dsl_body)
        body["size"] = size
        body["_source"] = ["event_id"]
        q_str = json.dumps(dsl_body, sort_keys=True)
        if len(q_str) > 100000:
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=q_str[:500] + "...[TRUNCATED]",
                status="RESOURCE_LIMIT_GUARD",
                matched_ids=frozenset(),
                latency_ms=0.0,
                error=f"Query length {len(q_str)} bytes exceeds 100KB Lucene node-safety guard",
            )
        t0 = time.perf_counter()
        try:
            res = self.client.search(index=self.index_name, body=body)
            hits = res.get("hits", {}).get("hits", [])
            matched = frozenset(str(h["_source"]["event_id"]) for h in hits)
            dt = (time.perf_counter() - t0) * 1000.0
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=q_str,
                status="OK",
                matched_ids=matched,
                latency_ms=dt,
            )
        except Exception as exc:
            dt = (time.perf_counter() - t0) * 1000.0
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=q_str,
                status="ENGINE_ERROR",
                matched_ids=frozenset(),
                latency_ms=dt,
                error=f"{type(exc).__name__}: {exc}",
            )


class SplunkEngine:
    """Splunk Enterprise adapter over localhost:8089 REST API."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8089,
        username: str = "admin",
        password: str = "SigtransTestbed!2026",
        index_name: str = "sigtrans",
        sourcetype: str = "sigtrans:canonical",
    ) -> None:
        self.name = "splunk"
        self.service = splunk_client.connect(
            host=host,
            port=port,
            username=username,
            password=password,
            scheme="https",
            verify=False,
        )
        self.version = str(self.service.info.get("version", "unknown"))
        self.index_name = index_name
        self.sourcetype = sourcetype

    def reset_and_ingest(self, events: list[dict[str, Any]], wait_seconds: float = 60.0) -> int:
        idx = self.service.indexes[self.index_name]
        idx.clean(timeout=60)
        return self.append_events(events, expected_total=len(events), wait_seconds=wait_seconds)

    def append_events(self, events: list[dict[str, Any]], expected_total: int | None = None, wait_seconds: float = 30.0) -> int:
        idx = self.service.indexes[self.index_name]
        payload = ("\n".join(json.dumps(ev, ensure_ascii=False) for ev in events) + "\n").encode("utf-8")
        idx.submit(payload, sourcetype=self.sourcetype, host="sigtrans-canonical")
        if expected_total is None:
            time.sleep(1.5)
            return self.count()
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            cnt = self.count()
            if cnt == expected_total:
                return cnt
            time.sleep(1.0)
        return self.count()

    def count(self) -> int:
        spl = f'search index={self.index_name} sourcetype="{self.sourcetype}" | stats count'
        rr = splunk_results.JSONResultsReader(
            self.service.jobs.oneshot(spl, output_mode="json", earliest_time="0", latest_time="now")
        )
        for item in rr:
            if isinstance(item, dict) and "count" in item:
                return int(item["count"])
        return 0

    def run_spl_query(self, spl_fragment: str) -> EngineQueryResult:
        # Handle leading pipeline commands (e.g. `search ... | regex ...`)
        trimmed = spl_fragment.strip()
        if trimmed.startswith("|"):
            full_spl = f'search index={self.index_name} sourcetype="{self.sourcetype}" {trimmed} | table event_id'
        else:
            # Split base search from subsequent pipe commands if any
            parts = trimmed.split("\n|", 1)
            base = parts[0].strip()
            tail = ("|" + parts[1]) if len(parts) > 1 else ""
            full_spl = (
                f'search index={self.index_name} sourcetype="{self.sourcetype}" ({base}) {tail} '
                "| table event_id"
            )
        t0 = time.perf_counter()
        try:
            stream = self.service.jobs.oneshot(
                full_spl,
                output_mode="json",
                count=0,
                earliest_time="0",
                latest_time="now",
            )
            rr = splunk_results.JSONResultsReader(stream)
            matched: set[str] = set()
            for item in rr:
                if isinstance(item, dict) and "event_id" in item:
                    matched.add(str(item["event_id"]))
            dt = (time.perf_counter() - t0) * 1000.0
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=full_spl,
                status="OK",
                matched_ids=frozenset(matched),
                latency_ms=dt,
            )
        except Exception as exc:
            dt = (time.perf_counter() - t0) * 1000.0
            return EngineQueryResult(
                engine=self.name,
                engine_version=self.version,
                query=full_spl,
                status="ENGINE_ERROR",
                matched_ids=frozenset(),
                latency_ms=dt,
                error=f"{type(exc).__name__}: {exc}",
            )
