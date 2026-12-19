"""E9 Real Telemetry Replay Harness (Windows Sysmon + PowerShell + optional Linux auditd).

Normalizes exported collector logs (without hand-editing raw payloads) into
canonical schema v1.0.0, preserves raw SHA-256 provenance hashes, and replays
selected SigmaHQ rules across Oracle, SQLite, OpenSearch, and Splunk.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaRule

from sigtrans.corpus import validate_event_against_schema
from sigtrans.oracle import ReferenceOracle


def normalize_sysmon_export(
    raw_json_path: Path,
    schema_fields: dict[str, Any],
    *,
    id_prefix: str = "e9_win",
) -> tuple[list[dict[str, Any]], str]:
    """Normalize exported sysmon_raw.json (nested EventData or flat OTRF JSON) while keeping raw hash."""
    raw_bytes = raw_json_path.read_bytes()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8-sig").strip()
    if text.startswith("["):
        items = json.loads(text)
    else:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(items, dict):
        items = [items]

    int_fields = {"DestinationPort", "SourcePort", "EventID"}
    bool_fields = {"Initiated"}

    out: list[dict[str, Any]] = []
    for idx, rec in enumerate(items):
        edata = rec.get("EventData") if isinstance(rec.get("EventData"), dict) else rec
        ts_raw = str(rec.get("TimeCreatedUtc") or rec.get("TimeCreated") or rec.get("@timestamp") or "2020-11-02T00:00:00Z").strip()
        if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", ts_raw):
            ts_raw = ts_raw.replace(" ", "T", 1)
        if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$", ts_raw):
            ts_raw += "Z"
        ts_raw = re.sub(r"(\.\d{6})\d+Z$", r"\1Z", ts_raw)
        rec_id = rec.get("RecordId") or rec.get("RecordNumber") or idx
        ev: dict[str, Any] = {
            "event_id": f"{id_prefix}_{idx:04d}_{rec_id}",
            "event_ts": ts_raw,
        }
        if rec.get("EventID") is not None:
            try:
                ev["EventID"] = int(rec["EventID"])
            except (TypeError, ValueError):
                pass
        # Map collector synonym ProviderName/SourceName -> Provider_Name if absent
        if "Provider_Name" not in edata and (rec.get("ProviderName") or rec.get("SourceName")):
            ev["Provider_Name"] = str(rec.get("ProviderName") or rec.get("SourceName"))

        for k, v in edata.items():
            if k not in schema_fields or k in ("event_id", "event_ts"):
                continue
            if v is None:
                continue
            if v == "-":
                ev[k] = "-"
                continue
            if k in int_fields:
                try:
                    ev[k] = int(v)
                except (TypeError, ValueError):
                    continue
            elif k in bool_fields:
                if isinstance(v, bool):
                    ev[k] = v
                else:
                    ev[k] = str(v).lower() == "true"
            else:
                ev[k] = str(v)
        validate_event_against_schema(ev, schema_fields)
        out.append(ev)
    return out, raw_sha


def _decode_proctitle(raw_pt: str) -> str:
    val = raw_pt.strip()
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return val[1:-1].strip()
    if len(val) >= 4 and len(val) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", val):
        try:
            decoded = bytes.fromhex(val).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if decoded:
                return decoded
        except ValueError:
            pass
    return val


def normalize_auditd_text(
    audit_log_path: Path,
    schema_fields: dict[str, Any],
    *,
    id_prefix: str = "e9_lnx",
) -> tuple[list[dict[str, Any]], str]:
    """Normalize Linux auditd / AUOMS_EXECVE records grouped by audit message ID."""
    from datetime import datetime, timezone

    raw_bytes = audit_log_path.read_bytes()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for idx, line in enumerate(raw_bytes.decode("utf-8", errors="replace").splitlines()):
        if not any(t in line for t in ("type=EXECVE", "type=SYSCALL", "type=AUOMS_EXECVE", "type=PROCTITLE")):
            continue
        m_id = re.search(r"(?:msg=)?audit\(([^)]+)\)", line)
        key = m_id.group(1) if m_id else str(idx)
        if key not in grouped:
            order.append(key)
            ts_iso = "2022-05-11T18:10:21Z" if "AUOMS_EXECVE" in line else "2020-11-10T07:48:12Z"
            if m_id:
                try:
                    epoch_s = float(m_id.group(1).split(":")[0])
                    ts_iso = datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except (ValueError, OSError):
                    pass
            grouped[key] = {
                "event_id": f"{id_prefix}_{len(order) - 1:04d}",
                "event_ts": ts_iso,
                "type": "SYSCALL",
            }
        ev = grouped[key]
        if "type=EXECVE" in line or "type=AUOMS_EXECVE" in line:
            ev["type"] = "EXECVE"
        for m in re.finditer(r'\b(a0|a1|exe|comm)="([^"]+)"', line):
            k, val = m.group(1), m.group(2)
            if k == "exe":
                ev["Image"] = val
            elif k in schema_fields:
                ev[k] = val
        m_pt = re.search(r"\bproctitle=(.*?)(?:\s+redactors=|$)", line)
        if m_pt and "CommandLine" not in ev and m_pt.group(1).strip():
            decoded = _decode_proctitle(m_pt.group(1))
            if decoded:
                ev["CommandLine"] = decoded
    out: list[dict[str, Any]] = []
    for key in order:
        ev = grouped[key]
        # Skip noise syscall-only records with no Image and no CommandLine
        if "Image" not in ev and "CommandLine" not in ev and "a0" not in ev:
            continue
        validate_event_against_schema(ev, schema_fields)
        out.append(ev)
    return out, raw_sha


def build_canonical_e9_batch(
    telemetry_root: Path,
    schema_path: Path,
    out_batch_path: Path,
) -> dict[str, Any]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    schema_fields = schema["fields"]
    events: list[dict[str, Any]] = []
    event_sources: dict[str, dict[str, Any]] = {}
    win_sha = ""
    lnx_sha = ""
    lnx_sys_sha = ""
    win_count = 0
    lnx_count = 0
    lnx_sys_count = 0
    bench_hashes: dict[str, str] = {}
    bench_count = 0

    win_sysmon = telemetry_root / "windows" / "sysmon_raw.json"
    if win_sysmon.exists():
        w_evs, win_sha = normalize_sysmon_export(win_sysmon, schema_fields, id_prefix="e9_win")
        for ev in w_evs:
            event_sources[ev["event_id"]] = {
                "product": "windows",
                "stream": "win_sysmon",
                "EventID": ev.get("EventID"),
                "Provider_Name": ev.get("Provider_Name"),
            }
        events.extend(w_evs)
        win_count = len(w_evs)

    lnx_audit = telemetry_root / "linux" / "audit_raw.log"
    if lnx_audit.exists():
        l_evs, lnx_sha = normalize_auditd_text(lnx_audit, schema_fields, id_prefix="e9_lnx")
        for ev in l_evs:
            event_sources[ev["event_id"]] = {
                "product": "linux",
                "stream": "lnx_auditd",
                "type": ev.get("type"),
            }
        events.extend(l_evs)
        lnx_count = len(l_evs)

    bench_dir = telemetry_root / "linux" / "auditlogsbench"
    if bench_dir.exists():
        for b_idx, log_file in enumerate(sorted(bench_dir.glob("*.log"))):
            b_evs, b_sha = normalize_auditd_text(log_file, schema_fields, id_prefix=f"e9_ab{b_idx}")
            for ev in b_evs:
                event_sources[ev["event_id"]] = {
                    "product": "linux",
                    "stream": "lnx_auditd",
                    "type": ev.get("type"),
                    "dataset": log_file.name,
                }
            events.extend(b_evs)
            bench_hashes[log_file.name] = b_sha
            bench_count += len(b_evs)

    lnx_sysmon = telemetry_root / "linux" / "linux_sysmon_raw.json"
    if lnx_sysmon.exists():
        ls_evs, lnx_sys_sha = normalize_sysmon_export(lnx_sysmon, schema_fields, id_prefix="e9_lnxsys")
        for ev in ls_evs:
            event_sources[ev["event_id"]] = {
                "product": "linux",
                "stream": "lnx_sysmon",
                "EventID": ev.get("EventID"),
            }
        events.extend(ls_evs)
        lnx_sys_count = len(ls_evs)

    out_batch_path.write_text(
        "\n".join(json.dumps(ev, ensure_ascii=False) for ev in events) + "\n",
        encoding="utf-8",
    )
    sources_path = out_batch_path.parent / "e9_event_sources.json"
    sources_path.write_text(json.dumps(event_sources, indent=2), encoding="utf-8")
    return {
        "windows_events": win_count,
        "windows_sysmon_sha256": win_sha,
        "linux_otrf_auditd_events": lnx_count,
        "linux_auditd_sha256": lnx_sha,
        "linux_auditlogsbench_events": bench_count,
        "linux_auditlogsbench_sha256": bench_hashes,
        "linux_sysmon_events": lnx_sys_count,
        "linux_sysmon_sha256": lnx_sys_sha,
        "total_linux_events": lnx_count + bench_count + lnx_sys_count,
        "total_canonical_events": len(events),
        "out_batch_path": str(out_batch_path),
        "sources_path": str(sources_path),
    }


def check_e9_inputs(telemetry_root: Path) -> dict[str, Any]:
    win_sysmon = telemetry_root / "windows" / "sysmon_raw.json"
    lnx_audit = telemetry_root / "linux" / "audit_raw.log"
    return {
        "windows_sysmon_present": win_sysmon.exists(),
        "linux_auditd_present": lnx_audit.exists(),
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--normalize", action="store_true")
    parser.add_argument("--telemetry-root", type=Path, default=Path("data/real_telemetry"))
    parser.add_argument("--schema", type=Path, default=Path("schema/canonical_schema_v1.json"))
    parser.add_argument("--out-batch", type=Path, default=Path("data/canonical_batch_e9.jsonl"))
    args = parser.parse_args()
    if args.normalize:
        print(json.dumps(build_canonical_e9_batch(args.telemetry_root, args.schema, args.out_batch), indent=2))
    else:
        print(json.dumps(check_e9_inputs(args.telemetry_root), indent=2))
