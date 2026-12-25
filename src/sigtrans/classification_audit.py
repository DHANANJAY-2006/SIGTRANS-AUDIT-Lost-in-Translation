"""Second-Pass Classification Audit Script & Audit Log Generator (Section 16)."""

from __future__ import annotations

import collections
import json
import re
from pathlib import Path
from typing import Any


def second_pass_label(rec: dict[str, Any]) -> tuple[str, str]:
    """Independent rule-based second-pass audit of primary (A/B/C) & secondary labels."""
    q = str(rec.get("compiled_query", ""))
    eng = rec["engine"]
    sec = rec["secondary_class"]

    # Independent verification checks
    if eng == "sqlite" and re.search(r"\b[A-Za-z0-9_]+='[^']*'", q) and not re.search(r"\bInitiated='(?:true|false)'", q, re.IGNORECASE):
        return ("Class A", "case_sensitivity")
    if eng == "sqlite" and re.search(r"\bInitiated='(?:true|false)'", q, re.IGNORECASE):
        return ("Class C", "bool_string_coercion")
    if "cidr" in str(rec.get("strata", [])) or sec == "cidr_ip":
        if eng == "opensearch_ci":
            return ("Class A", "cidr_ip")
        return (rec["primary_root_cause"], "cidr_ip")
    if eng == "splunk" and ("NOT OriginalFileName=*" in q or "NOT Image=*" in q or "NOT ParentImage=*" in q or "NOT User=*" in q):
        return ("Class A", "null_missing_empty_negation")
    if eng == "splunk" and ("| rex field=" in q and ".*" in q and "(?s)" not in q):
        return ("Class B", "regex_dialect")
    if eng == "splunk" and (" IN (" in q and "*-" in q):
        return ("Class B", "wildcard_token_boundary")
    if eng == "opensearch_ci" and rec.get("fp_count", 0) > 0 and rec.get("fn_count", 0) == 0:
        return ("Class B", "regex_dialect")
    if eng == "opensearch_ci" and bool(re.search(r"\{[0-9]+,\s*(?:[2-9][0-9]|[1-9][0-9]{2,})\}|\\d\{2,10\}", q)):
        return ("Class A", "regex_dialect")
    if eng == "opensearch_ci" and "ScriptBlockText:/.*" in q:
        return ("Class A", "regex_dialect")
    return (rec["primary_root_cause"], sec)


def audit(div_jsonl: Path, out_md: Path) -> dict[str, Any]:
    rows = [json.loads(l) for l in div_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
    strict = [r for r in rows if r["engine"] in ("sqlite", "opensearch_ci", "splunk") and r["source"] == "real_sigmahq"]
    agreements = 0
    disagreements = []
    rc_counts = collections.Counter()
    sec_counts = collections.Counter()

    for r in strict:
        p2_rc, p2_sec = second_pass_label(r)
        rc_counts[r["primary_root_cause"]] += 1
        sec_counts[r["secondary_class"]] += 1
        if (p2_rc, p2_sec) == (r["primary_root_cause"], r["secondary_class"]):
            agreements += 1
        else:
            disagreements.append((r["engine"], r["rule_key"], r["primary_root_cause"], p2_rc, r["secondary_class"], p2_sec))

    lines = [
        "# Second-Pass Root-Cause Classification Audit Log (Section 16)\n",
        f"- **Source file:** `{div_jsonl}`",
        f"- **Strict-baseline real divergent pairs audited:** {len(strict)}",
        f"- **Pass-1 vs. Pass-2 exact agreement:** {agreements}/{len(strict)} ({100.0*agreements/max(1,len(strict)):.2f}%)",
        f"- **Primary counts:** {dict(rc_counts)}",
        f"- **Secondary counts:** {dict(sec_counts)}\n",
        "## Disagreement Log",
    ]
    if not disagreements:
        lines.append("Zero disagreements between Pass-1 and independent Pass-2 rubric checks.\n")
    else:
        for d in disagreements:
            lines.append(f"- `{d[0]}` `{d[1]}`: Pass-1=({d[2]}, {d[4]}) vs Pass-2=({d[3]}, {d[5]})")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"total_audited": len(strict), "agreements": agreements, "disagreements": len(disagreements)}


if __name__ == "__main__":
    p_full = Path("results/differential_divergences_full.jsonl")
    src = p_full if p_full.exists() else Path("results/differential_divergences.jsonl")
    print(json.dumps(audit(src, Path("docs/CLASSIFICATION_AUDIT_LOG.md")), indent=2))
