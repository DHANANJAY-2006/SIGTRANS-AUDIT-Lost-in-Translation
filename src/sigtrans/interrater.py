"""Stratified Blind Inter-Rater Sample Generator and Cohen's Kappa Scorer (Section 16)."""

from __future__ import annotations

import argparse
import collections
import csv
import json
import random
from pathlib import Path
from typing import Any

import yaml


_ENGINE_CONTEXT = {
    "sqlite": "SQLite 3.54.1 typed DDL (TEXT without COLLATE NOCASE; INTEGER Initiated 1/0; LIKE ASCII-only; REGEXP UDF).",
    "opensearch_ci": "OpenSearch 2.18.0 (Lucene 9.12.0) keyword + lowercase_norm; DestinationIp/SourceIp mapped as type: ip.",
    "splunk": "Splunk Enterprise 9.4.1 with INDEXED_EXTRACTIONS=json and KV_MODE=json.",
}


def _load_witnesses(results_dir: Path) -> dict[tuple[str, str], dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for eng, fname in [
        ("sqlite", "minimized_witnesses_sqlite_full.jsonl"),
        ("opensearch_ci", "minimized_witnesses_opensearch_full.jsonl"),
        ("splunk", "minimized_witnesses_splunk_full.jsonl"),
    ]:
        p = results_dir / fname
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("source", "real_sigmahq") != "real_sigmahq":
                continue
            title = rec.get("sigma_rule_title")
            if title:
                out[(eng, title)] = rec.get("minimal_canonical_event", {})
    return out


def prepare_blind_sample(
    results_dir: Path,
    sigma_root: Path,
    out_csv: Path,
    key_json: Path,
    *,
    seed: int = 42,
) -> dict[str, Any]:
    rows = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    strict = [
        r for r in rows
        if r.get("source") == "real_sigmahq" and r.get("engine") in ("sqlite", "opensearch_ci", "splunk")
    ]
    events_by_id = {
        ev["event_id"]: ev
        for ev in (json.loads(l) for l in Path("data/canonical_batch_full.jsonl").read_text(encoding="utf-8").splitlines() if l.strip())
    }
    witnesses_by_title = _load_witnesses(results_dir)

    rng = random.Random(seed)
    selected: list[dict[str, Any]] = []

    # 1. Include 100% of OpenSearch CI and Splunk strict divergences
    os_rows = sorted([r for r in strict if r["engine"] == "opensearch_ci"], key=lambda r: r["rule_key"])
    sp_rows = sorted([r for r in strict if r["engine"] == "splunk"], key=lambda r: r["rule_key"])
    selected.extend(os_rows)
    selected.extend(sp_rows)

    # 2. Stratified sample of SQLite divergences: all non-case_sensitivity up to 10 (1 Unicode + 9 bool), plus 30 case_sensitivity
    sq_unicode = sorted([r for r in strict if r["engine"] == "sqlite" and r["secondary_class"] == "case_unicode"], key=lambda r: r["rule_key"])
    sq_bool = sorted([r for r in strict if r["engine"] == "sqlite" and r["secondary_class"] == "bool_string_coercion"], key=lambda r: r["rule_key"])
    sq_case = sorted([r for r in strict if r["engine"] == "sqlite" and r["secondary_class"] == "case_sensitivity"], key=lambda r: r["rule_key"])

    selected.extend(sq_unicode)
    selected.extend(rng.sample(sq_bool, min(9, len(sq_bool))))
    selected.extend(rng.sample(sq_case, min(30, len(sq_case))))

    # Deterministically shuffle so Pass-1 labels are completely blinded in order
    rng.shuffle(selected)

    out_csv.parent.mkdir(parents=True, exist_ok=True)
    key_records: list[dict[str, Any]] = []

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "sample_id",
                "engine",
                "rule_key",
                "rule_title",
                "detection_yaml",
                "compiled_query",
                "divergence_direction",
                "sample_witness_event",
                "engine_mapping_context",
                "rater2_class",
                "rater2_notes",
            ],
        )
        writer.writeheader()

        for idx, rec in enumerate(selected, start=1):
            sid = f"IRR-{idx:03d}"
            rkey = rec["rule_key"]
            yml_text = (sigma_root / rkey).read_text(encoding="utf-8", errors="replace")
            doc = yaml.safe_load(yml_text) or {}
            det_yaml = yaml.safe_dump({"detection": doc.get("detection", {})}, sort_keys=False).strip()

            wit_ev = witnesses_by_title.get((rec["engine"], rec.get("title", "")))
            if not wit_ev:
                wit_ev = events_by_id.get(rec.get("sample_event_id", ""), {})
            wit_clean = {k: v for k, v in wit_ev.items() if k not in ("event_id", "event_ts")}

            fn_c = rec.get("fn_count", 0)
            fp_c = rec.get("fp_count", 0)
            dir_parts = []
            if fn_c:
                dir_parts.append(f"FN ({fn_c})")
            if fp_c:
                dir_parts.append(f"FP ({fp_c})")
            direction = "; ".join(dir_parts)

            q_val = rec.get("compiled_query")
            q_str = json.dumps(q_val, ensure_ascii=False) if isinstance(q_val, dict) else str(q_val)

            writer.writerow(
                {
                    "sample_id": sid,
                    "engine": rec["engine"],
                    "rule_key": rkey,
                    "rule_title": rec.get("title", ""),
                    "detection_yaml": det_yaml,
                    "compiled_query": q_str,
                    "divergence_direction": direction,
                    "sample_witness_event": json.dumps(wit_clean, ensure_ascii=False),
                    "engine_mapping_context": _ENGINE_CONTEXT.get(rec["engine"], ""),
                    "rater2_class": "",
                    "rater2_notes": "",
                }
            )
            key_records.append(
                {
                    "sample_id": sid,
                    "engine": rec["engine"],
                    "rule_key": rkey,
                    "pass1_class": rec["primary_root_cause"],
                    "pass1_secondary": rec["secondary_class"],
                }
            )

    key_json.write_text(json.dumps({"seed": seed, "items": key_records}, indent=2), encoding="utf-8")
    return {
        "total_sample": len(selected),
        "by_engine": dict(collections.Counter(r["engine"] for r in selected)),
        "by_pass1_class": dict(collections.Counter(r["primary_root_cause"] for r in selected)),
        "csv_path": str(out_csv),
        "key_path": str(key_json),
    }


def _cohen_kappa(pairs: list[tuple[str, str]]) -> float:
    n = len(pairs)
    if n == 0:
        return 0.0
    labels = sorted({a for a, _ in pairs} | {b for _, b in pairs})
    po = sum(1 for a, b in pairs if a == b) / n
    c1 = collections.Counter(a for a, _ in pairs)
    c2 = collections.Counter(b for _, b in pairs)
    pe = sum((c1[lbl] / n) * (c2[lbl] / n) for lbl in labels)
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    return (po - pe) / (1.0 - pe)


def _norm_label(raw: str) -> str:
    s = raw.strip().upper().replace("CLASS", "").strip()
    if s in ("A", "B", "C"):
        return f"Class {s}"
    raise ValueError(f"Unrecognized class label {raw!r}; expected Class A, Class B, or Class C")


def score_blind_sample(csv_path: Path, key_json: Path, out_json: Path) -> dict[str, Any]:
    key_data = json.loads(key_json.read_text(encoding="utf-8"))
    key_by_id = {x["sample_id"]: x for x in key_data["items"]}

    pairs: list[tuple[str, str]] = []
    disagreements: list[dict[str, Any]] = []
    missing = []

    with csv_path.open("r", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sid = row["sample_id"]
            kinfo = key_by_id[sid]
            r2_raw = (row.get("rater2_class") or "").strip()
            if not r2_raw:
                missing.append(sid)
                continue
            r1 = kinfo["pass1_class"]
            r2 = _norm_label(r2_raw)
            pairs.append((r1, r2))
            if r1 != r2:
                disagreements.append(
                    {
                        "sample_id": sid,
                        "engine": kinfo["engine"],
                        "rule_key": kinfo["rule_key"],
                        "rater1": r1,
                        "rater2": r2,
                        "notes": row.get("rater2_notes", ""),
                    }
                )

    if missing:
        raise RuntimeError(f"Incomplete rater2_class labels for {len(missing)} rows: {missing[:10]}")

    n = len(pairs)
    agreed = sum(1 for a, b in pairs if a == b)
    kappa = _cohen_kappa(pairs)

    rng = random.Random(20261224)
    boot = []
    for _ in range(2000):
        sample = [pairs[rng.randrange(n)] for _ in range(n)]
        boot.append(_cohen_kappa(sample))
    boot.sort()
    ci95 = [round(boot[int(0.025 * len(boot))], 4), round(boot[int(0.975 * len(boot))], 4)]

    conf: dict[str, dict[str, int]] = collections.defaultdict(lambda: collections.Counter())
    for a, b in pairs:
        conf[a][b] += 1

    out = {
        "n_labeled": n,
        "exact_agreements": agreed,
        "percent_agreement": round(100.0 * agreed / max(1, n), 2),
        "cohens_kappa": round(kappa, 4),
        "kappa_ci95": ci95,
        "confusion_matrix_r1_vs_r2": {k: dict(v) for k, v in sorted(conf.items())},
        "disagreements": disagreements,
    }
    out_json.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--prepare", action="store_true")
    p.add_argument("--score", action="store_true")
    p.add_argument("--csv", type=Path, default=Path("docs/interrater_blind_sample.csv"))
    p.add_argument("--key", type=Path, default=Path("results/interrater_answer_key_private.json"))
    p.add_argument("--out", type=Path, default=Path("results/interrater_agreement.json"))
    args = p.parse_args()

    if args.prepare:
        print(json.dumps(prepare_blind_sample(Path("results"), Path("data/raw_corpus/sigma"), args.csv, args.key), indent=2))
    elif args.score:
        print(json.dumps(score_blind_sample(args.csv, args.key, args.out), indent=2))
    else:
        p.error("Specify --prepare or --score")


if __name__ == "__main__":
    main()
