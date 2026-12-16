"""Generate vector PDF figures and LaTeX tables directly from immutable result JSONs (E12, E13)."""

from __future__ import annotations

import collections
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def build_all(results_dir: Path, paper_dir: Path) -> None:
    fig_dir = paper_dir / "figures"
    tab_dir = paper_dir / "tables"
    fig_dir.mkdir(parents=True, exist_ok=True)
    tab_dir.mkdir(parents=True, exist_ok=True)

    e1 = json.loads((results_dir / "e1_compile_matrix" / "e1_summary.json").read_text())
    diff = json.loads((results_dir / "differential_summary_full.json").read_text())
    e11 = json.loads((results_dir / "e11_e12_defense_eval_full.json").read_text())
    live_p = results_dir / "e11_live_opensearch_splunk_eval_full.json"
    live = json.loads(live_p.read_text()) if live_p.exists() else {}
    e9_diff_p = results_dir / "differential_summary_e9.json"
    e9_diff = json.loads(e9_diff_p.read_text()) if e9_diff_p.exists() else {}
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip()
    ]

    # ------------------------------------------------------------------
    # Figure 1: Compile Success vs Activated Semantic Failure Rate
    # ------------------------------------------------------------------
    total_rules = e1["total_yaml_files"]
    compile_pcts = [
        100.0 * e1["backend_summary"]["opensearch"]["OK"] / total_rules,
        100.0 * e1["backend_summary"]["opensearch"]["OK"] / total_rules,
        100.0 * e1["backend_summary"]["opensearch"]["OK"] / total_rules,
        100.0 * e1["backend_summary"]["splunk"]["OK"] / total_rules,
        100.0 * e1["backend_summary"]["sqlite"]["OK"] / total_rules,
    ]
    labels = [
        "OpenSearch\n(Strict CI)",
        "OpenSearch\n(Strict Raw)",
        "OpenSearch\n(Default Dyn.)",
        "Splunk\n(9.4.1 JSON)",
        "SQLite\n(3.54.1)",
    ]
    keys = ["opensearch_ci", "opensearch_strict", "opensearch_default", "splunk", "sqlite"]
    div_rates = [
        100.0 * diff["per_engine"][k]["real_rules_divergent"] / max(1, diff["per_engine"][k]["real_rules_activated_in_oracle"])
        for k in keys
    ]

    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
    fig, ax = plt.subplots(figsize=(6.8, 3.0))
    x = list(range(len(labels)))
    w = 0.36
    b1 = ax.bar([i - w / 2 for i in x], compile_pcts, width=w, label="Compile Success (% of 3,163 rules)", color="#4C78A8")
    b2 = ax.bar([i + w / 2 for i in x], div_rates, width=w, label="Semantic Divergence (% of activated rules)", color="#E45756")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 118)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Compile Success vs. Real-Rule Semantic Divergence", pad=22)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.16), ncol=2, frameon=False, fontsize=8)
    for bar in b1:
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5, f"{bar.get_height():.1f}%", ha="center", va="bottom", fontsize=7.5)
    for bar in b2:
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5, f"{bar.get_height():.1f}%", ha="center", va="bottom", fontsize=7.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "fig_compile_vs_divergent.pdf")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 2: Strict-Mapping Divergences by Secondary Class & Engine
    # ------------------------------------------------------------------
    strict_divs = [d for d in divs if d["engine"] in ("sqlite", "opensearch_ci", "splunk") and d["source"] == "real_sigmahq"]
    sec_counts = collections.Counter(d["secondary_class"] for d in strict_divs)
    rc_counts = collections.Counter(d["primary_root_cause"] for d in strict_divs)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.8, 2.7))
    sec_items = sorted(sec_counts.items(), key=lambda kv: kv[1])
    ax1.barh([k.replace("_", " ") for k, _ in sec_items], [v for _, v in sec_items], color="#54A24B")
    ax1.set_xlabel("Divergent Real Rule/Backend Pairs")
    ax1.set_title("Strict-Baseline Divergence Classes")
    for idx, (_, v) in enumerate(sec_items):
        ax1.text(v + 4.0, idx, str(v), va="center", fontsize=8)
    ax1.set_xlim(0, max(v for _, v in sec_items) * 1.16)

    rc_labels = ["Class A\n(Compiler)", "Class B\n(Engine)", "Class C\n(Spec/Null)"]
    rc_vals = [rc_counts.get("Class A", 0), rc_counts.get("Class B", 0), rc_counts.get("Class C", 0)]
    bars = ax2.bar(rc_labels, rc_vals, color=["#F58518", "#4C78A8", "#B279A2"])
    ax2.set_ylabel("Pairs")
    ax2.set_title("Root-Cause Accountability")
    ax2.set_ylim(0, max(rc_vals) * 1.15)
    for b in bars:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 5.0, str(int(b.get_height())), ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(fig_dir / "fig_taxonomy_and_root_cause.pdf")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 3: Defense Efficacy Across Engines & Latency
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.8, 2.7))
    metrics_labels = ["Unsafe\nRecall", "Safe\nPass Rate", "SQLite\nFN Fixed", "OS CIDR\nFixed"]
    os_cidr_pct = 100.0 * live.get("opensearch", {}).get("cidr_ip_rewrite_exact_fixed", 0) / max(1, live.get("opensearch", {}).get("cidr_ip_rewrite_tested", 1))
    metrics_vals = [
        e11["verifier_detection"]["unsafe_recall_pct"],
        100.0 - e11["verifier_detection"]["clean_safe_false_block_rate_pct"],
        e11["sqlite_bounded_rewrite"]["fn_elimination_pct_of_rewritable"],
        os_cidr_pct,
    ]
    bars1 = ax1.bar(metrics_labels, metrics_vals, color="#4C78A8")
    ax1.set_ylim(0, 115)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("Pre-Deployment Verification & Rewrites")
    for b in bars1:
        ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}%", ha="center", va="bottom", fontsize=8)

    lat_labels = ["CI\nMed", "CI\np95", "CI\np99", "SQL\nOrig", "SQL\nRew"]
    lat_vals = [
        e11["latency_benchmarks_ms"]["ci_verify_median_ms"],
        e11["latency_benchmarks_ms"]["ci_verify_p95_ms"],
        e11["latency_benchmarks_ms"]["ci_verify_p99_ms"],
        e11["latency_benchmarks_ms"]["sqlite_orig_median_ms"],
        e11["latency_benchmarks_ms"]["sqlite_rew_median_ms"],
    ]
    bars2 = ax2.bar(lat_labels, lat_vals, color=["#72B7B2", "#72B7B2", "#72B7B2", "#E45756", "#54A24B"])
    ax2.set_ylim(0, max(lat_vals) * 1.22 if lat_vals else 1.0)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_title("Verification & Rewrite Latency")
    for b in bars2:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.015, f"{b.get_height():.3f}", ha="center", va="bottom", fontsize=7.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "fig_defense_and_latency.pdf")
    plt.close(fig)

    # ------------------------------------------------------------------
    # LaTeX Tables
    # ------------------------------------------------------------------
    tab_e1 = (
        "\\begin{table}[t]\n\\centering\n"
        "\\caption{E1 Compile Matrix Across All 3,163 SigmaHQ Rules (Commit \\texttt{f4a212d3}).}\n"
        "\\label{tab:e1_compile}\n"
        "\\begin{tabular}{llrrr}\n\\toprule\n"
        "Backend & Version & Compiled & Unsupp. & Rate (\\%) \\\\\n\\midrule\n"
        f"OpenSearch & {e1['versions']['pysigma-backend-opensearch']} & {e1['backend_summary']['opensearch']['OK']} & {e1['backend_summary']['opensearch']['UNSUPPORTED_FEATURE']} & {100.0*e1['backend_summary']['opensearch']['OK']/total_rules:.2f} \\\\\n"
        f"Splunk & {e1['versions']['pysigma-backend-splunk']} & {e1['backend_summary']['splunk']['OK']} & {e1['backend_summary']['splunk']['UNSUPPORTED_FEATURE']} & {100.0*e1['backend_summary']['splunk']['OK']/total_rules:.2f} \\\\\n"
        f"SQLite & {e1['versions']['pysigma-backend-sqlite']} & {e1['backend_summary']['sqlite']['OK']} & {e1['backend_summary']['sqlite']['UNSUPPORTED_FEATURE']} & {100.0*e1['backend_summary']['sqlite']['OK']/total_rules:.2f} \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    (tab_dir / "table_e1_compile.tex").write_text(tab_e1, encoding="utf-8")

    rows = []
    for k, lbl in [
        ("sqlite", "SQLite (3.54.1, strict)"),
        ("opensearch_ci", "OpenSearch (2.18.0, keyword+CI)"),
        ("splunk", "Splunk (9.4.1, JSON)"),
        ("opensearch_strict", "OpenSearch (keyword, no CI)"),
        ("opensearch_default", "OpenSearch (default dynamic)"),
    ]:
        p = diff["per_engine"][k]
        rows.append(
            f"{lbl} & {p['real_rules_activated_in_oracle']} & {p['real_rules_divergent']} & {p['real_rules_with_fn']} & {p['real_rules_with_fp']} & {p['probe_divergent']} \\\\"
        )
    tab_g1 = (
        "\\begin{table}[t]\n\\centering\\footnotesize\n"
        "\\caption{Exhaustive Differential Execution Across 2,393 Schema-Covered Real Rules and 38 Probes (2,925 Canonical Events, 100\\% Ingest Parity).}\n"
        "\\label{tab:gate1_summary}\n"
        "\\begin{tabular}{lrrrrr}\n\\toprule\n"
        "Engine Config & Act. & Div. & FN & FP & Probes \\\\\n\\midrule\n"
        + "\n".join(rows[:3])
        + "\n\\midrule\n\\multicolumn{6}{l}{\\textit{Mapping/Normalizer Sensitivity Controls (Separate from Strict Baseline)}} \\\\\n"
        + "\n".join(rows[3:])
        + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    (tab_dir / "table_gate1_summary.tex").write_text(tab_g1, encoding="utf-8")

    spl_live = live.get("splunk", {})
    os_live = live.get("opensearch", {})
    tab_e11 = (
        "\\begin{table}[t]\n\\centering\\footnotesize\n"
        "\\caption{E11 Pre-Deployment Verification, Bounded Rewrites, and E12 Latency Benchmarks (Exhaustive Corpus, $N{=}10$ Live Reps).}\n"
        "\\label{tab:e11_defense}\n"
        "\\begin{tabular}{lr}\n\\toprule\n"
        "Evaluation Metric & Measured Value \\\\\n\\midrule\n"
        f"Unsafe divergent real pairs flagged (recall) & {e11['verifier_detection']['unsafe_flagged']}/{e11['verifier_detection']['unsafe_real_pairs_checked']} ({e11['verifier_detection']['unsafe_recall_pct']:.2f}\\%) \\\\\n"
        f"Clean-construct safe pairs false-blocked & {e11['verifier_detection']['clean_safe_false_blocks']}/{e11['verifier_detection']['clean_safe_set_pairs_checked']} ({e11['verifier_detection']['clean_safe_false_block_rate_pct']:.2f}\\%) \\\\\n"
        f"SQLite FN completely eliminated by rewrite & {e11['sqlite_bounded_rewrite']['fully_eliminated_fn_rules']}/{e11['sqlite_bounded_rewrite']['rewritable_rules']} ({e11['sqlite_bounded_rewrite']['fn_elimination_pct_of_rewritable']:.2f}\\%) \\\\\n"
        f"OpenSearch default \\texttt{{.keyword}} FN reduced & {os_live.get('default_dynamic_dot_keyword_fn_reduced', 0)}/{os_live.get('default_dynamic_dot_keyword_sample_tested', 0)} \\\\\n"
        f"OpenSearch \\texttt{{ip}}-mapped CIDR exact fixed & {os_live.get('cidr_ip_rewrite_exact_fixed', 0)}/{os_live.get('cidr_ip_rewrite_tested', 0)} \\\\\n"
        f"Splunk null/IN rewrite error-reduced & {spl_live.get('splunk_rewrites_error_reduced', 0)}/{spl_live.get('splunk_rewritable_real_rules', 0)} \\\\\n"
        f"CI static check latency (median / p95 / p99) & {e11['latency_benchmarks_ms']['ci_verify_median_ms']:.3f} / {e11['latency_benchmarks_ms']['ci_verify_p95_ms']:.3f} / {e11['latency_benchmarks_ms']['ci_verify_p99_ms']:.3f} ms \\\\\n"
        f"OpenSearch query latency orig / rew (median) & {os_live.get('orig_median_ms', 0):.3f} / {os_live.get('rew_median_ms', 0):.3f} ms \\\\\n"
        f"Splunk query latency orig / rew (median) & {spl_live.get('orig_median_ms', 0):.2f} / {spl_live.get('rew_median_ms', 0):.2f} ms \\\\\n"
        "\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )
    (tab_dir / "table_e11_defense.tex").write_text(tab_e11, encoding="utf-8")

    if e9_diff:
        e9_rows = []
        for k, lbl in [
            ("sqlite", "SQLite (3.54.1, strict)"),
            ("opensearch_ci", "OpenSearch (2.18.0, keyword+CI)"),
            ("splunk", "Splunk (9.4.1, JSON)"),
            ("opensearch_strict", "OpenSearch (keyword, no CI)"),
            ("opensearch_default", "OpenSearch (default dynamic)"),
        ]:
            p = e9_diff["per_engine"][k]
            e9_rows.append(
                f"{lbl} & {p['real_rules_activated_in_oracle']} & {p['real_rules_divergent']} & {p['real_rules_with_fn']} & {p['real_rules_with_fp']} & {p['real_exec_errors']} \\\\"
            )
        tab_e9 = (
            "\\begin{table}[t]\n\\centering\\footnotesize\n"
            "\\caption{E9 Real Telemetry Replay Across 2,360 OTRF Windows Sysmon/Security/PS \\& Linux \\texttt{auditd} Events (100\\% Ingest Parity).}\n"
            "\\label{tab:e9_telemetry}\n"
            "\\begin{tabular}{lrrrrr}\n\\toprule\n"
            "Engine Config & Act. & Div. & FN & FP & Err \\\\\n\\midrule\n"
            + "\n".join(e9_rows[:3])
            + "\n\\midrule\n"
            + "\n".join(e9_rows[3:])
            + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n"
        )
        (tab_dir / "table_e9_telemetry.tex").write_text(tab_e9, encoding="utf-8")


if __name__ == "__main__":
    build_all(Path("results"), Path("paper"))
    print("Built all figures and tables in paper/figures and paper/tables.")
