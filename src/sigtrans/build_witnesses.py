"""Generate minimal delta-reduced witnesses for real SQLite divergences (Section 15)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sigtrans.engines import SQLiteEngine
from sigtrans.minimizer import minimize_witness
from sigtrans.oracle import ReferenceOracle
from sigtrans.runner import load_batch, load_rules


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch", type=Path, default=Path("data/canonical_batch_v2.jsonl"))
    parser.add_argument("--corpus", type=Path, default=Path("results/e2_corpus_selected.jsonl"))
    parser.add_argument("--suffix", default="")
    args = parser.parse_args()

    batch = {ev["event_id"]: ev for ev in load_batch(args.batch)}
    rules = {
        r["rule_key"]: r
        for r in load_rules(args.corpus, Path("data/raw_corpus/sigma"))
    }
    div_path = Path(f"results/differential_divergences{args.suffix}.jsonl")
    divs = [
        json.loads(l)
        for l in div_path.read_text().splitlines()
        if l.strip()
    ]
    oracle = ReferenceOracle()
    sq = SQLiteEngine(Path("mappings/sqlite_schema_v1.sql"))

    witnesses = []
    for d in divs:
        if d["engine"] != "sqlite" or d["source"] != "real_sigmahq":
            continue
        rkey = d["rule_key"]
        eid = (d["fn_ids"] or d["fp_ids"])[0]
        ev = batch[eid]
        compiled_q = d["compiled_query"]

        def _eval_sq(cand_ev: dict) -> bool:
            sq.reset_and_ingest([cand_ev])
            res = sq.run_query(compiled_q)
            return cand_ev["event_id"] in res.matched_ids

        w = minimize_witness(
            rules[rkey]["yaml_text"],
            ev,
            oracle,
            _eval_sq,
            engine_name="sqlite",
            engine_version=sq.version,
            compiled_query=compiled_q,
        )
        if w:
            w["secondary_class"] = d["secondary_class"]
            w["primary_root_cause"] = d["primary_root_cause"]
            witnesses.append(w)

    sq.close()
    out_p = Path(f"results/minimized_witnesses_sqlite{args.suffix}.jsonl")
    out_p.write_text("\n".join(json.dumps(w, ensure_ascii=False) for w in witnesses) + "\n", encoding="utf-8")
    print(f"Minimized SQLite witnesses: {len(witnesses)} -> {out_p}")


if __name__ == "__main__":
    main()
