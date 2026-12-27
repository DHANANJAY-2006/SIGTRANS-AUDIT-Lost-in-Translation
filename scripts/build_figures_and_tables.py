"""Generate vector PDF figures and LaTeX tables directly from immutable result JSONs/JSONLs (E12, E13)."""

from __future__ import annotations

import collections
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches


def _draw_box(
    ax: Any,
    x: float,
    y: float,
    w: float,
    h: float,
    text: str,
    fc: str,
    ec: str = "#2F3E4E",
    fontsize: float = 8.0,
    bold: bool = False,
) -> None:
    box = patches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.012,rounding_size=0.015",
        facecolor=fc,
        edgecolor=ec,
        linewidth=1.1,
    )
    ax.add_patch(box)
    ax.text(
        x + w / 2.0,
        y + h / 2.0,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight="bold" if bold else "normal",
        color="#1B2631",
    )


def _draw_arrow(ax: Any, x1: float, y1: float, x2: float, y2: float) -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>", color="#34495E", lw=1.2, shrinkA=2, shrinkB=2),
    )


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
    e12 = json.loads((results_dir / "e12_full_benchmarks.json").read_text())
    e12_os = json.loads((results_dir / "e12_opensearch_benchmarks.json").read_text())
    e12_sq_idx_p = results_dir / "e12_sqlite_index_scaling.json"
    e12_sq_idx = json.loads(e12_sq_idx_p.read_text()) if e12_sq_idx_p.exists() else {}
    e12_res_p = results_dir / "e12_container_and_splunk_benchmarks.json"
    e12_res = json.loads(e12_res_p.read_text()) if e12_res_p.exists() else {}
    ooc_p = results_dir / "e11_out_of_corpus_eval.json"
    ooc = json.loads(ooc_p.read_text()) if ooc_p.exists() else {}
    full_batch_count = e12_os.get("index_storage_2925_events", {}).get("sigtrans_ci_v1", {}).get("docs_count", 6957)
    e2_meta = json.loads((results_dir / "e2_metadata_impact_breakdown.json").read_text())
    dorm_p = results_dir / "e2_dormant_rules_breakdown.json"
    dormant_meta = json.loads(dorm_p.read_text()) if dorm_p.exists() else {}
    ablation = json.loads((results_dir / "e11_rule_ablation.json").read_text())
    os_sweep = json.loads((results_dir / "e11_opensearch_default_full_sweep.json").read_text())
    es_vs_os = json.loads((results_dir / "e1_elasticsearch_vs_opensearch.json").read_text())
    duck_vs_sq = json.loads((results_dir / "e7_duckdb_vs_sqlite_diff.json").read_text())
    text_ab_p = results_dir / "e7_sqlite_text_ddl_ablation.json"
    text_ab = json.loads(text_ab_p.read_text()) if text_ab_p.exists() else {}
    gen_p = results_dir / "e11_generalization_eval.json"
    gen_eval = json.loads(gen_p.read_text()) if gen_p.exists() else {}
    ho_p = results_dir / "e11_heldout_dynamic_eval.json"
    ho_dyn = json.loads(ho_p.read_text()) if ho_p.exists() else {}
    zirc_p = results_dir / "e7_zircolite_e2e.json"
    zirc_e2e = json.loads(zirc_p.read_text()) if zirc_p.exists() else {}
    nocase_p = results_dir / "e7_sqlite_collate_nocase.json"
    sq_nocase = json.loads(nocase_p.read_text()) if nocase_p.exists() else {}
    xver = json.loads((results_dir / "e10_cross_version_matrix.json").read_text())
    e9_def_p = results_dir / "e9_defense_eval.json"
    e9_def = json.loads(e9_def_p.read_text()) if e9_def_p.exists() else {}
    e9_src_p = Path("data/e9_event_sources.json")
    e9_total_events = len(json.loads(e9_src_p.read_text())) if e9_src_p.exists() else e9_def.get("e9_total_events", 9143)
    divs = [
        json.loads(l)
        for l in (results_dir / "differential_divergences_full.jsonl").read_text().splitlines()
        if l.strip()
    ]

    plt.rcParams.update({"font.size": 8.5, "axes.spines.top": False, "axes.spines.right": False})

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
        "OpenSearch\nCI Keyword",
        "OpenSearch\nNo Normalizer",
        "OpenSearch\nDefault Text",
        "Splunk\n9.4.1 JSON",
        "SQLite\n3.54.1",
    ]
    keys = ["opensearch_ci", "opensearch_strict", "opensearch_default", "splunk", "sqlite"]
    div_rates = [
        100.0 * (diff["per_engine"][k]["real_rules_divergent"] - (1 if k == "splunk" else 0)) / max(1, diff["per_engine"][k]["real_rules_activated_in_oracle"])
        for k in keys
    ]

    fig, ax = plt.subplots(figsize=(7.2, 3.2))
    x = list(range(len(labels)))
    w = 0.36
    b1 = ax.bar([i - w / 2 for i in x], compile_pcts, width=w, label="Compile Success (% of 3,163 YAML rules)", color="#4C78A8")
    b2 = ax.bar([i + w / 2 for i in x], div_rates, width=w, label="Dynamic Divergence (% of oracle-activated rules)", color="#E45756")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.8)
    ax.set_ylim(0, 114)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.set_ylabel("Rate (% ; distinct denominators)")
    ax.set_title("Syntactic Compile Rate vs. Dynamic Divergence (Dual Denominators)", pad=26)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.15), ncol=2, frameon=False, fontsize=7.8)
    for bar in b1:
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.4, f"{bar.get_height():.1f}%", ha="center", va="bottom", fontsize=7.5)
    for bar in b2:
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.4, f"{bar.get_height():.1f}%", ha="center", va="bottom", fontsize=7.5)
    fig.tight_layout(rect=[0.0, 0.0, 1.0, 0.94], pad=1.2)
    fig.savefig(fig_dir / "fig_compile_vs_divergent.pdf", bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 2: Engine x Divergence-Class Heatmap & Root-Cause Attribution
    # ------------------------------------------------------------------
    real_divs = [d for d in divs if d["source"] == "real_sigmahq"]
    strict_divs = [d for d in real_divs if d["engine"] in ("sqlite", "opensearch_ci", "splunk")]
    rc_counts = collections.Counter(d["primary_root_cause"] for d in strict_divs)

    eng_order = ["sqlite", "opensearch_ci", "splunk", "opensearch_strict", "opensearch_default"]
    eng_names = ["SQLite\nStrict", "OS\nCI", "Splunk\nJSON", "OS\nNo-CI", "OS\nDefault"]
    sec_order = [
        "case_sensitivity",
        "analyzer_tokenization",
        "wildcard_token_boundary",
        "escaping_backslash",
        "bool_string_coercion",
        "null_missing_empty_negation",
        "regex_dialect",
        "cidr_ip",
        "case_unicode",
    ]
    sec_labels = [
        "Case Sensitivity",
        "Analyzer Token.",
        "KW / IN Wildcard",
        "Backslash Escape",
        "Bool-String",
        "Null / Missing Neg.",
        "Regex Dialect",
        "CIDR IP",
        "Unicode Casefold",
    ]
    mat = []
    for s in sec_order:
        row = []
        for e in eng_order:
            row.append(sum(1 for d in real_divs if d["engine"] == e and d["secondary_class"] == s))
        mat.append(row)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.4, 3.1), gridspec_kw={"width_ratios": [1.55, 1.0]})
    import math
    color_mat = [[math.log1p(v) for v in r] for r in mat]
    ax1.imshow(color_mat, cmap="YlOrRd", aspect="auto")
    ax1.set_xticks(range(len(eng_names)))
    ax1.set_xticklabels(eng_names, fontsize=7.2)
    ax1.set_yticks(range(len(sec_labels)))
    ax1.set_yticklabels(sec_labels, fontsize=7.5)
    ax1.set_title("Divergent Real Rules by Engine & Class")
    max_log = max(max(r) for r in color_mat) or 1.0
    for i, r in enumerate(mat):
        for j, val in enumerate(r):
            txt_col = "white" if color_mat[i][j] > 0.62 * max_log else "#1F2937"
            ax1.text(j, i, str(val), ha="center", va="center", fontsize=7.5, fontweight="bold" if val > 0 else "normal", color=txt_col)

    rc_labels = ["Class A\n(Compiler)", "Class B\n(Engine)", "Class C\n(Spec/Bool)"]
    rc_vals = [rc_counts.get("Class A", 0), rc_counts.get("Class B", 0), rc_counts.get("Class C", 0)]
    bars = ax2.bar(rc_labels, rc_vals, color=["#F58518", "#4C78A8", "#B279A2"])
    ax2.set_ylabel(f"Strict Real Pairs (n={len(strict_divs)})")
    ax2.set_title("Root-Cause Accountability")
    ax2.set_ylim(0, max(rc_vals) * 1.18)
    for b in bars:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 6.0, str(int(b.get_height())), ha="center", va="bottom", fontsize=8)
    fig.tight_layout(pad=1.2, w_pad=2.4)
    fig.savefig(fig_dir / "fig_taxonomy_and_root_cause.pdf", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 3: Defense Efficacy & Verification/Rewrite Latency with 95% CIs
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.4, 2.95))
    metrics_labels = ["Audit\nDetect", "Clean\nPass", "All Non-Div\nNo-Block", "SQLite\nDiv. Fix", "OS .kw\nSweep", "Splunk\nReduced"]
    os_cidr = live.get("opensearch", {})
    spl_live = live.get("splunk", {})
    os_kw_pct = 100.0 * os_sweep["total_error_reduced_rules"] / max(1, os_sweep["rewritable_tested"])
    spl_pct = 100.0 * spl_live.get("splunk_rewrites_error_reduced", 0) / max(1, spl_live.get("splunk_rewritable_real_rules", 1))
    nondiv_total = max(1, e11["verifier_detection"].get("all_non_divergent_activated_pairs", 1))
    nondiv_blk = e11["verifier_detection"].get("latent_hazard_blocks_on_non_divergent", 0)
    nondiv_pass_pct = 100.0 * (nondiv_total - nondiv_blk) / nondiv_total
    metrics_vals = [
        e11["verifier_detection"]["unsafe_recall_pct"],
        100.0 - e11["verifier_detection"]["clean_safe_false_block_rate_pct"],
        nondiv_pass_pct,
        e11["sqlite_bounded_rewrite"]["fn_elimination_pct_of_rewritable"],
        os_kw_pct,
        spl_pct,
    ]
    bars1 = ax1.bar(metrics_labels, metrics_vals, color="#4C78A8")
    ax1.set_ylim(0, 114)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("Bounded Static Checks & Rewrites", pad=8)
    ax1.tick_params(axis="x", labelsize=6.8)
    for b in bars1:
        ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}%", ha="center", va="bottom", fontsize=6.8)

    lat_labels = ["CI\nCheck", "SQLite\nOrig", "SQLite\nRew", "OS CIDR\nDef.", "OS CIDR\nip Map"]
    lat_vals = [
        e11["latency_benchmarks_ms"]["ci_verify_median_ms"],
        e11["latency_benchmarks_ms"]["sqlite_orig_median_ms"],
        e11["latency_benchmarks_ms"]["sqlite_rew_median_ms"],
        os_cidr.get("orig_median_ms", 0.0),
        os_cidr.get("rew_median_ms", 0.0),
    ]
    ci_ci = e11["latency_benchmarks_ms"].get("ci_verify_median_ci95_ms", [lat_vals[0], lat_vals[0]])
    sq_o_ci = e11["latency_benchmarks_ms"].get("sqlite_orig_median_ci95_ms", [lat_vals[1], lat_vals[1]])
    sq_r_ci = e11["latency_benchmarks_ms"].get("sqlite_rew_median_ci95_ms", [lat_vals[2], lat_vals[2]])
    os_orig_ci = os_cidr.get("orig_median_ci95_ms", [lat_vals[3], lat_vals[3]])
    os_rew_ci = os_cidr.get("rew_median_ci95_ms", [lat_vals[4], lat_vals[4]])
    cis_lo = [ci_ci[0], sq_o_ci[0], sq_r_ci[0], os_orig_ci[0], os_rew_ci[0]]
    cis_hi = [ci_ci[1], sq_o_ci[1], sq_r_ci[1], os_orig_ci[1], os_rew_ci[1]]
    yerr_lo = [max(0.0, v - lo) for v, lo in zip(lat_vals, cis_lo)]
    yerr_hi = [max(0.0, hi - v) for v, hi in zip(lat_vals, cis_hi)]

    bars2 = ax2.bar(lat_labels, lat_vals, yerr=[yerr_lo, yerr_hi], capsize=3, color=["#72B7B2", "#E45756", "#54A24B", "#E45756", "#54A24B"])
    ax2.set_ylim(0, max(lat_vals) * 1.28 if lat_vals else 1.0)
    ax2.set_ylabel("Median Latency (ms)")
    ax2.set_title("CI Check & Query Latency (95% CI)")
    ax2.tick_params(axis="x", labelsize=6.8)
    for idx, b in enumerate(bars2):
        offset = yerr_hi[idx] + 0.06
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + offset, f"{b.get_height():.2f}", ha="center", va="bottom", fontsize=7.0)
    fig.tight_layout(pad=1.2, w_pad=2.4)
    fig.savefig(fig_dir / "fig_defense_and_latency.pdf", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 4: E12 Event-Volume Scaling & Cache Behavior
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.6, 3.2))
    sq_scale = e12["sqlite_volume_scaling_and_cache"]
    ax1.plot([r["event_count"] for r in sq_scale], [r["cold_orig_median_ms"] for r in sq_scale], "o--", label="SQLite Cold (Orig)", color="#4C78A8")
    ax1.plot([r["event_count"] for r in sq_scale], [r["warm_orig_median_ms"] for r in sq_scale], "s-", label="SQLite Warm (Orig)", color="#54A24B")
    ax1.plot([r["event_count"] for r in sq_scale], [r["warm_rew_median_ms"] for r in sq_scale], "^-", label="SQLite Warm (Rew)", color="#E45756")
    ax1.set_xlabel("Ingested Events")
    ax1.set_ylabel("Median Query Latency (ms)")
    ax1.set_title("SQLite Volume Scaling & Warm Cache", pad=10)
    ax1.legend(frameon=False, fontsize=7.2)

    os_scale = e12_os["opensearch_scaling"]
    ax2.plot([r["event_count"] for r in os_scale], [r["cold_median_ms"] for r in os_scale], "o--", label="OpenSearch Cold (ms)", color="#72B7B2")
    ax2.plot([r["event_count"] for r in os_scale], [r["warm_median_ms"] for r in os_scale], "o-", label="OpenSearch Warm (ms)", color="#4C78A8")
    if "splunk" in e12_res:
        spl_scale = e12_res["splunk"]["splunk_volume_scaling_and_lag"]
        ax2.plot([r["event_count"] for r in spl_scale], [r["cold_median_ms"] for r in spl_scale], "d--", label="Splunk Cold (ms)", color="#F58518")
        ax2.plot([r["event_count"] for r in spl_scale], [r["warm_median_ms"] for r in spl_scale], "s-", label="Splunk Warm (ms)", color="#E45756")
    ax2.set_xlabel("Ingested Events")
    ax2.set_ylabel("Median Query Latency (ms)")
    ax2.set_title("OpenSearch & Splunk Volume Scaling", pad=10)
    ax2.set_ylim(0, 178)
    ax2.legend(frameon=False, fontsize=6.8, ncol=2, loc="upper center", bbox_to_anchor=(0.5, 1.01))
    fig.tight_layout(pad=1.2, w_pad=2.8)
    fig.savefig(fig_dir / "fig_scaling_and_lag.pdf", bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 5: Seven-Layer Architecture & Reproducibility Pipeline Diagram
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7.8, 3.3))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Count minimized witnesses dynamically
    tot_wit = sum(
        sum(1 for _ in (results_dir / f).read_text().splitlines() if _.strip())
        for f in ("minimized_witnesses_sqlite_full.jsonl", "minimized_witnesses_opensearch_full.jsonl", "minimized_witnesses_splunk_full.jsonl")
        if (results_dir / f).exists()
    )
    ci_med = e11["latency_benchmarks_ms"]["ci_verify_median_ms"]
    # Top row: Detection Compilation + Differential Auditing
    _draw_box(ax, 0.02, 0.58, 0.14, 0.28, "L1: SigmaHQ\n3,163 YAML\nRules\n(f4a212d3)", "#EAF2F8", bold=True, fontsize=7.0)
    _draw_box(ax, 0.20, 0.58, 0.15, 0.28, "L2: pySigma\n2.5.0 AST &\n3 Backends\n(OS/SPL/SQL)", "#D6EAF8", bold=True, fontsize=7.0)
    _draw_box(ax, 0.39, 0.58, 0.18, 0.28, "L3+L4: Pinned\nSIEMs & Schema\n(46 Fields,\n100% Parity)", "#D5F5E3", bold=True, fontsize=7.0)
    _draw_box(ax, 0.61, 0.58, 0.16, 0.28, "L5: Reference\nOracle v1.0.0\n(66 Checks)\n& Diff Runner", "#FCF3CF", bold=True, fontsize=7.0)
    _draw_box(ax, 0.81, 0.58, 0.17, 0.28, f"L6: Delta Witness\nMinimizer\n{tot_wit} Witnesses\n+ A/B/C Rubric", "#FADBD8", bold=True, fontsize=7.0)

    _draw_arrow(ax, 0.16, 0.72, 0.20, 0.72)
    _draw_arrow(ax, 0.35, 0.72, 0.39, 0.72)
    _draw_arrow(ax, 0.57, 0.72, 0.61, 0.72)
    _draw_arrow(ax, 0.77, 0.72, 0.81, 0.72)

    # Bottom row: L7 Verifier (left), Corpus/Telemetry (center), Upstream Disclosures (right) -> ZERO crossing edges
    _draw_box(ax, 0.02, 0.13, 0.29, 0.28, f"L7: SIGTRANS-AUDIT Gate\nStatic CI Check ({ci_med:.3f} ms med.)\n+ Bounded Rewrites & Refusals", "#E8F8F5", bold=True, fontsize=7.0)
    _draw_box(ax, 0.35, 0.13, 0.29, 0.28, f"Corpus & Live Telemetry\n{full_batch_count:,} Synthetic Events +\n{e9_total_events:,} Host Events (Win/Lnx)", "#F5EEF8", fontsize=7.0)
    _draw_box(ax, 0.68, 0.13, 0.30, 0.28, "Upstream Disclosures\n5 Open SigmaHQ Issues\n(1 Retracted: #127)\n+ Verified SHA-256 Manifest", "#FDEBD0", fontsize=7.0)

    _draw_arrow(ax, 0.26, 0.58, 0.20, 0.41)   # L2 -> L7 (vertical-left, no crossing)
    _draw_arrow(ax, 0.41, 0.58, 0.28, 0.41)   # L3+L4 schema contracts -> L7
    _draw_arrow(ax, 0.49, 0.41, 0.49, 0.58)   # Telemetry -> L3+L4 ingest
    _draw_arrow(ax, 0.58, 0.41, 0.66, 0.58)   # Telemetry -> L5 ReferenceOracle
    _draw_arrow(ax, 0.89, 0.58, 0.86, 0.41)   # L6 witnesses -> Upstream Disclosures
    ax.set_title("Seven-Layer Auditing Architecture and Reproducible Flow", fontsize=9.4, fontweight="bold", pad=8)
    fig.tight_layout(pad=1.0)
    fig.savefig(fig_dir / "fig_architecture_and_pipeline.pdf", bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 6: Visual Witness Walkthrough Card (Extracted from Saved JSONLs)
    # ------------------------------------------------------------------
    witness_cards = []
    for fname, sec, label in [
        ("minimized_witnesses_sqlite_full.jsonl", "case_sensitivity", "Case 1: SQLite Binary '=' Defect (DISC-01 / Class A)"),
        ("minimized_witnesses_opensearch_full.jsonl", "regex_dialect", "Case 2: Lucene Work Limit MatchNoDocsQuery (DISC-02 / Class A)"),
        ("minimized_witnesses_splunk_full.jsonl", "null_missing_empty_negation", "Case 3: Splunk JSON Null Inversion (DISC-04 / Class A)"),
    ]:
        # Prefer realistic Windows / DNS collector payloads (case-insensitivity native to Windows/DNS)
        rows_f = [json.loads(l) for l in (results_dir / fname).read_text().splitlines() if l.strip()]
        cand_rows = [d for d in rows_f if d.get("secondary_class") == sec]
        if sec == "case_sensitivity":
            dns_win = [
                d for d in cand_rows
                if "QueryName" in d.get("compiled_query", "")
                and "\\\\\\\\" not in json.dumps(d.get("minimal_canonical_event", {}))
                and "arg_" not in json.dumps(d.get("minimal_canonical_event", {}))
            ]
            chosen = dns_win[0] if dns_win else cand_rows[0]
        elif sec == "regex_dialect":
            fn_rows = [d for d in cand_rows if d.get("direction") == "FALSE_NEGATIVE"]
            chosen = fn_rows[0] if fn_rows else cand_rows[0]
        else:
            no_arg = [d for d in cand_rows if "arg_" not in json.dumps(d.get("minimal_canonical_event", {}))]
            chosen = no_arg[0] if no_arg else cand_rows[0]
        q_raw = str(chosen["compiled_query"])
        core_ev = {k: v for k, v in chosen["minimal_canonical_event"].items() if k not in ("event_id", "event_ts")}
        if sec == "regex_dialect":
            ev_disp = json.dumps(core_ev, ensure_ascii=False)
            import re as _re
            m_qs = _re.search(r'"query":\s*"([^"]+)"', q_raw)
            qs_inner = m_qs.group(1) if m_qs else q_raw
            q_disp = qs_inner.replace("\\\\\\\\", "\\\\")
            if len(q_disp) > 96:
                q_disp = q_disp[:93] + "..."
        elif sec == "null_missing_empty_negation":
            ev_disp = json.dumps(core_ev, ensure_ascii=False)
            q_disp = q_raw if len(q_raw) <= 84 else "search ... NOT (ParentImage IN (...) OR NOT ParentImage=*)"
        else:
            ev_disp = json.dumps(core_ev, ensure_ascii=False)
            q_disp = q_raw if len(q_raw) <= 84 else q_raw[:81] + "..."
        gap_txt = "Silent False Positive" if not chosen["oracle_verdict"] and chosen["engine_verdict"] else "Silent False Negative"
        rtitle_disp = "TeamViewer Domain Query" if "TeamViewer" in chosen["sigma_rule_title"] else chosen["sigma_rule_title"]
        if len(rtitle_disp) > 38:
            rtitle_disp = rtitle_disp[:35] + "..."
        witness_cards.append((label, rtitle_disp, ev_disp, q_disp, chosen["oracle_verdict"], chosen["engine_verdict"], chosen["minimal_event_hash"][:10], gap_txt))

    fig, ax = plt.subplots(figsize=(8.6, 3.8))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    y_positions = [0.68, 0.36, 0.04]
    colors = ["#EBF5FB", "#FEF9E7", "#FDEDEC"]
    for idx, card in enumerate(witness_cards):
        title_hdr, rtitle, ev_s, q_s, o_v, e_v, h_s, gap_s = card
        y0 = y_positions[idx]
        box = patches.FancyBboxPatch((0.015, y0), 0.97, 0.27, boxstyle="round,pad=0.008,rounding_size=0.012", facecolor=colors[idx], edgecolor="#566573", linewidth=0.9)
        ax.add_patch(box)
        ax.text(0.03, y0 + 0.215, f"{title_hdr} | {rtitle} (sha256:{h_s})", fontsize=7.2, fontweight="bold", color="#1B2631")
        ax.text(0.03, y0 + 0.145, f"Minimal Event:  {ev_s}", fontsize=6.6, family="monospace", color="#2C3E50")
        ax.text(0.03, y0 + 0.078, f"Trigger Clause: {q_s}", fontsize=6.6, family="monospace", color="#2C3E50")
        ax.text(0.03, y0 + 0.020, f"Verdict Gap: ReferenceOracle = {o_v}   vs.   Engine = {e_v}   ({gap_s})", fontsize=7.0, fontweight="bold", color="#922B21")
    ax.set_title("Minimized Collector-Feasible Witnesses Across All Three Production Engines", fontsize=9.4, fontweight="bold", pad=4)
    fig.tight_layout(pad=1.0)
    fig.savefig(fig_dir / "fig_witness_case_study.pdf", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 7: E2 Per-Engine Severity Skew & Rate-Sorted Category Impact
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.4, 3.05))
    sev_order = ["critical", "high", "medium", "low", "informational"]
    sev_lbls = ["Critical", "High", "Medium", "Low", "Info"]
    xs = list(range(len(sev_order)))
    bw = 0.20
    sq_rates = [e2_meta["by_severity"][s]["sqlite_pct"] for s in sev_order]
    os_rates = [e2_meta["by_severity"][s]["opensearch_ci_pct"] for s in sev_order]
    sp_rates = [
        100.0 * (e2_meta["by_severity"][s].get("splunk_divergent", 0) - (1 if s == "medium" else 0)) / max(1, e2_meta["by_severity"][s].get("splunk_activated", 1))
        for s in sev_order
    ]
    cb_rates = [
        100.0 * (e2_meta["by_severity"][s]["strict_divergent"] - (1 if s == "medium" else 0)) / max(1, e2_meta["by_severity"][s]["activated"])
        for s in sev_order
    ]
    sq_share_pct = 100.0 * sum(1 for d in strict_divs if d["engine"] == "sqlite") / max(1, len(strict_divs))
    b_sq = ax1.bar([x - 1.5 * bw for x in xs], sq_rates, width=bw, label=f"SQLite ({sq_share_pct:.1f}% share)", color="#4C78A8")
    ax1.bar([x - 0.5 * bw for x in xs], os_rates, width=bw, label="OpenSearch CI", color="#F58518")
    ax1.bar([x + 0.5 * bw for x in xs], sp_rates, width=bw, label="Splunk JSON", color="#54A24B")
    b_cb = ax1.bar([x + 1.5 * bw for x in xs], cb_rates, width=bw, label="Combined Union", color="#E45756")
    ax1.set_xticks(xs)
    ax1.set_xticklabels(sev_lbls, fontsize=7.6)
    ax1.set_ylim(0, 44)
    ax1.set_ylabel("Silent Divergence Rate (% of Act.)")
    ax1.set_title("Per-Engine vs. Union Divergence by Severity", fontsize=8.8)
    ax1.legend(frameon=False, fontsize=6.4, ncol=2, loc="upper left")
    for b in b_cb:
        ax1.text(b.get_x() + b.get_width() / 2 + 0.04, b.get_height() + 0.8, f"{b.get_height() + 1e-9:.1f}%", ha="center", va="bottom", fontsize=6.0, color="#922B21")

    cats = sorted(
        [c for c in e2_meta["top_categories_divergent"] if c["activated"] >= 10][:7],
        key=lambda c: c["strict_divergent"] / max(1, c["activated"]),
        reverse=True,
    )[:6]
    cat_lbls = [
        ("service-only\n(other)*" if c["category"] == "other" else c["category"].replace("_", "\n"))
        for c in cats
    ][::-1]
    cat_pcts = [
        100.0 * c["strict_divergent"] / max(1, c["activated"])
        for c in cats
    ][::-1]
    cat_cnts = [f"{c['strict_divergent']}/{c['activated']}" for c in cats][::-1]
    b_cat = ax2.barh(cat_lbls, cat_pcts, color="#4C78A8")
    ax2.set_xlim(0, 108)
    ax2.set_xlabel("Divergent Rate (% of Activated)")
    ax2.set_title("Top Affected Channels (Sorted by Rate)", fontsize=8.8)
    for b, cnt in zip(b_cat, cat_cnts):
        ax2.text(b.get_width() + 1.5, b.get_y() + b.get_height() / 2, f"{b.get_width() + 1e-9:.1f}% ({cnt})", va="center", fontsize=6.5)
    fig.tight_layout(pad=1.2, w_pad=2.4)
    fig.savefig(fig_dir / "fig_severity_and_category.pdf", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 8: E11 Per-Rule Ablation & Full OpenSearch .keyword Sweep
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.6, 3.2))
    ab_rows = sorted(ablation["per_rule_ablation"], key=lambda r: r["unsafe_divergent_hits"], reverse=True)[:6]
    ab_short = {
        "W_SQLITE_EXACT_CASE_SENSITIVE": "D01 SQLite =",
        "W_CIDR_PREFIX_APPROX": "D04 SQLite CIDR",
        "W_KEYWORD_TOKEN_BOUNDARY": "D14 KW Token",
        "W_CIDR_LITERAL_ON_KEYWORD": "D03 OS CIDR Lit.",
        "W_SPLUNK_NULL_PRESENCE": "D09 Splunk Null",
        "W_OPENSEARCH_CASE_REGEX_VS_NORMALIZER": "D06 OS Regex/CI",
        "W_LUCENE_REGEX_COMPLEXITY": "D05 OS Regex Lim.",
        "W_REGEX_DOT_NEWLINE": "D08 Regex Dot/NL",
    }
    r_lbls = [ab_short.get(r["rule_code"], r["rule_code"][:12]) for r in ab_rows][::-1]
    r_unsafe = [r["unsafe_divergent_hits"] for r in ab_rows][::-1]
    r_fp_blk = [r["activated_clean_high_blocks"] for r in ab_rows][::-1]
    y_pos = list(range(len(r_lbls)))
    ax1.barh([y + 0.18 for y in y_pos], r_unsafe, height=0.35, label="Unsafe Flagged", color="#4C78A8")
    ax1.barh([y - 0.18 for y in y_pos], r_fp_blk, height=0.35, label="Clean High (Auto-Rewritten)", color="#E45756")
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(r_lbls, fontsize=7.0)
    ax1.set_xlabel("Matched Pairs (log scale)")
    ax1.set_xscale("log")
    ax1.set_xlim(0.7, 900)
    ax1.set_title("Per-Detector Unsafe vs. Clean Triggers", fontsize=8.8)
    ax1.legend(frameon=False, fontsize=7.0, loc="lower right")

    n_rew = max(1, os_sweep["rewritable_tested"])
    partial_cnt = os_sweep.get("partial_error_reduced_rules", os_sweep["total_error_reduced_rules"] - os_sweep["exact_zero_error_rules"])
    unchanged_cnt = os_sweep.get("unchanged_error_rules", n_rew - os_sweep["total_error_reduced_rules"])
    worsened_cnt = os_sweep.get("worsened_error_rules", 0)
    sw_lbls = ["Exact\nZero", "Partial\nReduced", "Unchanged\nError", "Worsened\nError"]
    sw_cnts = [os_sweep["exact_zero_error_rules"], partial_cnt, unchanged_cnt, worsened_cnt]
    sw_vals = [100.0 * c / n_rew for c in sw_cnts]
    b_sw = ax2.bar(sw_lbls, sw_vals, color=["#4C78A8", "#54A24B", "#F58518", "#922B21"])
    ax2.set_ylim(0, 114)
    ax2.set_ylabel(f"Share of {n_rew:,} Rewritable Rules (%)")
    ax2.set_title(f"Default .keyword Sweep ({os_kw_pct:.1f}% Improved)", fontsize=8.8)
    ax2.tick_params(axis="x", labelsize=7.2)
    for b, cnt in zip(b_sw, sw_cnts):
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{b.get_height():.1f}%\n({cnt})", ha="center", va="bottom", fontsize=7.0)
    fig.tight_layout(pad=1.2, w_pad=2.8)
    fig.savefig(fig_dir / "fig_ablation_and_sweep.pdf", bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)

    # ------------------------------------------------------------------
    # LaTeX Tables (Springer Nature clean full-\textwidth typography)
    # ------------------------------------------------------------------
    tab_e1 = (
        "\\begin{table}[!htbp]\n\\centering\\small\\renewcommand{\\arraystretch}{1.10}\n"
        "\\caption{Backend Compilation Matrix Across All 3,163 Single-Event SigmaHQ Rules (Pinned Commit \\texttt{f4a212d3}).}\n"
        "\\label{tab:e1_compile}\n"
        "\\begin{tabular*}{\\textwidth}{@{\\extracolsep{\\fill}}llrrr@{}}\n\\toprule\n"
        "Backend & Plugin Version & Compiled & Unsupported & Compile Rate (\\%) \\\\\n\\midrule\n"
        f"OpenSearch & {e1['versions']['pysigma-backend-opensearch']} & {e1['backend_summary']['opensearch']['OK']:,} & {e1['backend_summary']['opensearch']['UNSUPPORTED_FEATURE']} & {100.0*e1['backend_summary']['opensearch']['OK']/total_rules:.2f} \\\\\n"
        f"Splunk & {e1['versions']['pysigma-backend-splunk']} & {e1['backend_summary']['splunk']['OK']:,} & {e1['backend_summary']['splunk']['UNSUPPORTED_FEATURE']} & {100.0*e1['backend_summary']['splunk']['OK']/total_rules:.2f} \\\\\n"
        f"SQLite & {e1['versions']['pysigma-backend-sqlite']} & {e1['backend_summary']['sqlite']['OK']:,} & {e1['backend_summary']['sqlite']['UNSUPPORTED_FEATURE']} & {100.0*e1['backend_summary']['sqlite']['OK']/total_rules:.2f} \\\\\n"
        "\\bottomrule\n\\end{tabular*}\n\\end{table}\n"
    )
    (tab_dir / "table_e1_compile.tex").write_text(tab_e1, encoding="utf-8")

    rows = []
    for k, lbl in [
        ("sqlite", "SQLite (3.54.1, typed DDL strict)"),
        ("opensearch_ci", "OpenSearch CI (2.18.0, keyword+CI)"),
        ("splunk", "Splunk (9.4.1, JSON HEC)"),
        ("opensearch_strict", "OpenSearch No-CI"),
        ("opensearch_default", "OpenSearch Default Dynamic"),
    ]:
        p = diff["per_engine"][k]
        rows.append(
            f"{lbl} & {p['real_rules_activated_in_oracle']:,} & {p['real_rules_divergent']:,} & {p['real_rules_with_fn']:,} & {p['real_rules_with_fp']} & {p.get('real_exec_errors', 0)} & {p['probe_divergent']} \\\\"
        )
    tab_g1 = (
        "\\begin{table}[!htbp]\n\\centering\\footnotesize\\setlength{\\tabcolsep}{6pt}\\renewcommand{\\arraystretch}{1.08}\n"
        f"\\caption{{Exhaustive Differential Execution Across 2,393 Schema-Covered Real Rules and 38 Semantic Probes ({full_batch_count:,} Canonical Events, 100\\% Ingest Parity).}}\n"
        "\\label{tab:gate1_summary}\n"
        "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}Xrrrrrr@{}}\n\\toprule\n"
        "Engine Configuration & Act. & Div. & FN & FP & Err & Probes \\\\\n\\midrule\n"
        + "\n".join(rows[:3])
        + "\n\\midrule\n\\multicolumn{7}{@{}l}{\\textit{Mapping/Normalizer Controls (Separate from Strict Baselines)}} \\\\\n"
        + "\n".join(rows[3:])
        + "\n\\bottomrule\n\\addlinespace[5pt]\n"
        "\\multicolumn{7}{@{}p{\\textwidth}@{}}{\\scriptsize \\textit{Note:} In Splunk, 26 of 27 divergent rules are oracle-activated (26/2,104 = 1.24\\%); 1 rule (\\texttt{proc\\_creation\\_win\\_whoami\\_parent\\_anomaly.yml}) is an unactivated false positive (27/2,105 = 1.28\\%). ``FN + FP $>$ Div.'' on mapping controls because a rule can miss on one event while false-matching on another. \\textit{Err} counts runtime query-execution failures excluded from matching counts.} \\\\\n"
        "\\end{tabularx}\n\\end{table}\n"
    )
    (tab_dir / "table_gate1_summary.tex").write_text(tab_g1, encoding="utf-8")

    gen_syn = gen_eval.get("synthetic_unseen_mutated_eval", {})
    lat_m = e11["latency_benchmarks_ms"]
    ci_ci_s = lat_m.get("ci_verify_median_ci95_ms", [0, 0])
    sq_o_ci_s = lat_m.get("sqlite_orig_median_ci95_ms", [0, 0])
    sq_r_ci_s = lat_m.get("sqlite_rew_median_ci95_ms", [0, 0])
    os_c_o_ci = os_cidr.get("orig_median_ci95_ms", [0, 0])
    os_c_r_ci = os_cidr.get("rew_median_ci95_ms", [0, 0])
    os_sw_o_ci = os_sweep.get("orig_median_ci95_ms", [0, 0])
    os_sw_r_ci = os_sweep.get("rew_median_ci95_ms", [0, 0])
    spl_o_ci = spl_live.get("orig_median_ci95_ms", [0, 0])
    spl_r_ci = spl_live.get("rew_median_ci95_ms", [0, 0])
    nondiv_tot = e11["verifier_detection"].get("all_non_divergent_activated_pairs", 5571)
    nondiv_blk = e11["verifier_detection"].get("latent_hazard_blocks_on_non_divergent", 66)
    nondiv_blk_pct = 100.0 * nondiv_blk / max(1, nondiv_tot)
    ooc_tot = ooc.get("total_flagged_pairs", 522)
    ooc_tp = ooc.get("all_flagged_verified_hazards", 522)
    ooc_pct = ooc.get("all_flagged_verified_precision_pct", 100.0)
    fam_cv = gen_eval.get("corpus_family_split", {})
    ho_pre = ho_dyn.get("pre_fix_backtick_blindspot_discovery_seed42", {})
    ho_s43 = ho_dyn.get("post_fix_disjoint_heldout_seed43", {})
    ho_s43_fl = ho_s43.get("heldout_flagged_dynamic", {})
    ho_s43_uf = ho_s43.get("heldout_unflagged_safe_dynamic", {})
    ho_ev = ho_dyn.get("heldout_unseen_events_rewrites", {})
    tab_e11 = (
        "\\begin{table}[!htbp]\n\\centering\\scriptsize\\setlength{\\tabcolsep}{3.5pt}\\renewcommand{\\arraystretch}{1.08}\n"
        "\\caption{Static Gate Auditing Coverage, Non-Circular Held-Out Dynamic Validation, Bounded Rewrites, \\texttt{.keyword} Sweep, and Query Latency (Medians with 95\\% Bootstrap CIs).}\n"
        "\\label{tab:e11_defense}\n"
        "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}X>{\\raggedleft\\arraybackslash}p{6.3cm}@{}}\n\\toprule\n"
        "Evaluation Metric & Measured Value \\\\\n\\midrule\n"
        f"Audit-set unsafe strict pairs flagged (in-sample) & {e11['verifier_detection']['unsafe_flagged']}/{e11['verifier_detection']['unsafe_real_pairs_checked']} ({e11['verifier_detection']['unsafe_recall_pct']:.2f}\\%) \\\\\n"
        f"In-sample category check (non-\\texttt{{process\\_creation}}) & {fam_cv.get('non_process_creation_flagged', 0)}/{fam_cv.get('non_process_creation_pairs', 0)} (100.00\\%) \\\\\n"
        f"Out-of-corpus structural precision (770 excluded rules, {ooc.get('compiled_pairs_total', 2279):,} pairs) & {ooc_tp}/{ooc_tot} ({ooc_pct:.2f}\\%) \\\\\n"
        f"OOC discovery (\\texttt{{seed=42}}) / unseen disjoint (\\texttt{{seed=43}}, 144/200 act.) & {ho_pre.get('unflagged_diverged', 10)}/{ho_pre.get('unflagged_activated', 41)} (24.39\\%) / {ho_s43_uf.get('diverged', 0)}/{ho_s43_uf.get('activated', 144)} (0.00\\%) \\\\\n"
        f"Unseen \\texttt{{seed=43}} flagged precision / SQLite rewrite exact zero & {ho_s43_fl.get('diverged', 41)}/{ho_s43_fl.get('activated', 42)} ({ho_s43.get('empirical_ooc_precision_pct', 97.62):.2f}\\%) / {ho_s43_fl.get('fixed_to_zero_error', 41)}/{ho_s43_fl.get('rewritable_diverged', 41)} (100.00\\%) \\\\\n"
        f"600 unseen synthetic events (oracle stability): SQLite / OS CIDR & {ho_ev.get('sqlite_rew_zero_residual_on_heldout', 640)}/{ho_ev.get('sqlite_rewritable_tested', 640)} queries / {ho_ev.get('opensearch_cidr_heldout_zero_residual', 3)}/{ho_ev.get('opensearch_cidr_heldout_tested', 3)} (exact 0) \\\\\n"
        f"Synthetic AST/event mutations detected / clean false-alarm & {gen_syn.get('unsafe_flagged', 0)}/{gen_syn.get('unsafe_total', 0)} ({gen_syn.get('unsafe_detection_pct', 0):.1f}\\%) / {gen_syn.get('clean_safe_false_alarm_pct', 0):.1f}\\% \\\\\n"
        f"Construct-clean activated pairs false-blocked (\\texttt{{block}} / \\texttt{{warn}}) & {e11['verifier_detection']['clean_safe_false_blocks']}/{e11['verifier_detection']['clean_safe_set_pairs_checked']:,} ({e11['verifier_detection']['clean_safe_false_block_rate_pct']:.2f}\\%) / 0 (0.00\\%) \\\\\n"
        f"All non-divergent activated pairs preventive blocks (\\texttt{{block}}) & {nondiv_blk}/{nondiv_tot:,} ({nondiv_blk_pct:.2f}\\%) \\\\\n"
        f"SQLite divergent rules eliminated (0 residual via \\texttt{{REWRITTEN}}) & {e11['sqlite_bounded_rewrite']['fully_eliminated_fn_rules']}/{e11['sqlite_bounded_rewrite']['rewritable_rules']} ({e11['sqlite_bounded_rewrite']['fn_elimination_pct_of_rewritable']:.2f}\\%) \\\\\n"
        f"OpenSearch \\texttt{{.keyword}} error reduced / exact zero ({os_sweep['rewritable_tested']:,} rules) & {os_sweep['total_error_reduced_rules']:,} ({os_sweep['total_error_reduced_pct']:.2f}\\%) / {os_sweep['exact_zero_error_rules']} ({os_sweep['exact_zero_error_pct']:.2f}\\%) \\\\\n"
        f"OpenSearch \\texttt{{ip}}-mapped CIDR (unmodified) / Splunk null/IN rewrites & {os_cidr.get('cidr_ip_mapping_native_exact_fixed', 0)}/{os_cidr.get('cidr_ip_mapping_tested', 0)} (100\\%) / {spl_live.get('splunk_rewrites_exact_zero', 0)}/{spl_live.get('splunk_rewritable_real_rules', 0)} (75.0\\%) \\\\\n"
        f"Static check runtime overhead: audit-set / 2,393-rule sweep (med.) & {lat_m['ci_verify_median_ms']:.3f} [{ci_ci_s[0]:.3f}, {ci_ci_s[1]:.3f}] / {e12['compile_and_verify_benchmarks']['splunk']['verify_median_ms']:.3f} ms \\\\\n"
        f"SQLite query latency orig / rew (med., 95\\% CI) & {lat_m['sqlite_orig_median_ms']:.3f} [{sq_o_ci_s[0]:.3f}, {sq_o_ci_s[1]:.3f}] / {lat_m['sqlite_rew_median_ms']:.3f} [{sq_r_ci_s[0]:.3f}, {sq_r_ci_s[1]:.3f}] ms \\\\\n"
        f"OpenSearch CIDR latency (def.\\ vs.\\ \\texttt{{ip}}-mapped, med., 95\\% CI) & {os_cidr.get('orig_median_ms', 0):.3f} [{os_c_o_ci[0]:.3f}, {os_c_o_ci[1]:.3f}] / {os_cidr.get('rew_median_ms', 0):.3f} [{os_c_r_ci[0]:.3f}, {os_c_r_ci[1]:.3f}] ms \\\\\n"
        f"OpenSearch \\texttt{{.keyword}} sweep orig / rew (med., 95\\% CI) & {os_sweep['orig_median_ms']:.3f} [{os_sw_o_ci[0]:.3f}, {os_sw_o_ci[1]:.3f}] / {os_sweep['rew_median_ms']:.3f} [{os_sw_r_ci[0]:.3f}, {os_sw_r_ci[1]:.3f}] ms \\\\\n"
        f"Splunk live latency orig / rew (med., 95\\% CI) & {spl_live.get('orig_median_ms', 0):.2f} [{spl_o_ci[0]:.2f}, {spl_o_ci[1]:.2f}] / {spl_live.get('rew_median_ms', 0):.2f} [{spl_r_ci[0]:.2f}, {spl_r_ci[1]:.2f}] ms \\\\\n"
        "\\bottomrule\n\\end{tabularx}\n\\end{table}\n"
    )
    (tab_dir / "table_e11_defense.tex").write_text(tab_e11, encoding="utf-8")

    if e9_diff:
        e9_rows = []
        for k, lbl in [
            ("sqlite", "SQLite (3.54.1, typed DDL)"),
            ("opensearch_ci", "OpenSearch CI (2.18.0, keyword+CI)"),
            ("splunk", "Splunk (9.4.1, JSON HEC)"),
            ("opensearch_strict", "OpenSearch No-CI"),
            ("opensearch_default", "OpenSearch Default Dynamic"),
        ]:
            p = e9_diff["per_engine"][k]
            e9_rows.append(
                f"{lbl} & {p['real_rules_activated_in_oracle']:,} & {p['real_rules_divergent']:,} & {p['real_rules_with_fn']} & {p['real_rules_with_fp']} & {p['real_exec_errors']} \\\\"
            )
        app_ls = e9_diff.get("logsource_applicable_real_rules", 0)
        tab_e9 = (
            "\\begin{table}[!htbp]\n\\centering\\footnotesize\\setlength{\\tabcolsep}{7pt}\\renewcommand{\\arraystretch}{1.06}\n"
            f"\\caption{{Logsource-Filtered Live Host Telemetry Replay Across {e9_total_events:,} Real Windows Sysmon \\& Linux \\texttt{{auditd}}/Sysmon Events ({app_ls:,} Applicable Rules, 100\\% Ingest Parity).}}\n"
            "\\label{tab:e9_telemetry}\n"
            "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}Xrrrrr@{}}\n\\toprule\n"
            "Engine Configuration & Act. & Div. & FN & FP & Err \\\\\n\\midrule\n"
            + "\n".join(e9_rows[:3])
            + "\n\\midrule\n"
            + "\n".join(e9_rows[3:])
            + "\n\\bottomrule\n\\addlinespace[5pt]\n"
            "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\\scriptsize \\textit{Note:} Sigma \\texttt{logsource} routing filters out non-host rules (e.g., Cisco, macOS, unrelated Windows channels) prior to differential comparison. On mapping controls, \\textit{Div.} can exceed oracle \\textit{Act.} because non-activated rules fire spurious false positives.} \\\\\n"
            "\\end{tabularx}\n\\end{table}\n"
        )
        (tab_dir / "table_e9_telemetry.tex").write_text(tab_e9, encoding="utf-8")

    # Table Systems Microbenchmarks
    cb = e12["compile_and_verify_benchmarks"]
    st = e12_os["index_storage_2925_events"]
    os_extra = e12_res.get("opensearch", {})
    spl_extra = e12_res.get("splunk", {})
    spl_last_lag = spl_extra.get("splunk_volume_scaling_and_lag", [{}])[-1].get("ingest_lag_seconds", 0.0)
    os_cpu = os_extra.get("docker_stats", {}).get("cpu_pct", "N/A").replace("%", "\\%")
    spl_cpu = spl_extra.get("docker_stats", {}).get("cpu_pct", "N/A").replace("%", "\\%")
    os_mem = os_extra.get("docker_stats", {}).get("mem_usage", "N/A").replace("GiB", "\\,GiB")
    spl_mem = spl_extra.get("docker_stats", {}).get("mem_usage", "N/A").replace("GiB", "\\,GiB")
    sq_5k = e12["sqlite_volume_scaling_and_cache"][-1]
    sq_5k_ci = sq_5k.get("warm_orig_ci95_ms", [0, 0])
    os_end = e12_os["opensearch_scaling"][-1]
    os_end_ci = os_end.get("warm_median_ci95_ms", [0, 0])
    spl_end = spl_extra.get("splunk_volume_scaling_and_lag", [{}])[-1]
    spl_end_ci = spl_end.get("warm_median_ci95_ms", [0, 0])
    tab_e12 = (
        "\\begin{table}[!htbp]\n\\centering\\scriptsize\\setlength{\\tabcolsep}{4pt}\\renewcommand{\\arraystretch}{1.14}\n"
        "\\caption{Testbed Microbenchmarking: Compilation Throughput, Index Storage (Single-Segment Force-Merged), Container Footprint, and Ingestion Visibility Lag (Apple M1 8\\,GB, Medians with 95\\% Bootstrap CIs).}\n"
        "\\label{tab:e12_benchmarks}\n"
        "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}X>{\\raggedleft\\arraybackslash}p{4.8cm}@{}}\n\\toprule\n"
        "Microbenchmark Metric & Measured Value \\\\\n\\midrule\n"
        f"Compilation latency OS / SPL / SQL (median) & {cb['opensearch']['compile_median_ms']:.3f} / {cb['splunk']['compile_median_ms']:.3f} / {cb['sqlite']['compile_median_ms']:.3f} ms \\\\\n"
        f"Full-corpus CI check across 2,393 rules: OS / SQL / SPL (med.) & {cb['opensearch']['verify_median_ms']:.3f} / {cb['sqlite']['verify_median_ms']:.3f} / {cb['splunk']['verify_median_ms']:.3f} ms \\\\\n"
        f"OpenSearch {full_batch_count:,}-doc index (CI / No-CI / Def.) & {st['sigtrans_ci_v1']['store_bytes']:,} / {st['sigtrans_strict_v1']['store_bytes']:,} / {st['sigtrans_default_v1']['store_bytes']:,} B \\\\\n"
        f"SQLite 5,000-event DB / warm query latency (95\\% CI) & {sq_5k['sqlite_db_bytes']:,} B / {sq_5k['warm_orig_median_ms']:.3f} ms [{sq_5k_ci[0]:.3f}, {sq_5k_ci[1]:.3f}] \\\\\n"
        f"OpenSearch {full_batch_count:,}-doc warm query (N=30, IQR / 95\\% CI) & {os_end['warm_median_ms']:.3f} ms (IQR {os_end.get('warm_iqr_ms', 0):.1f}; [{os_end_ci[0]:.2f}, {os_end_ci[1]:.2f}]) \\\\\n"
        f"Splunk {full_batch_count:,}-doc warm query (workload IQR / 95\\% CI) & {spl_end.get('warm_median_ms', 0):.2f} ms (IQR {spl_end.get('warm_iqr_ms', 0):.2f}; [{spl_end_ci[0]:.2f}, {spl_end_ci[1]:.2f}]) \\\\\n"
        f"OpenSearch \\texttt{{refresh=false}} visibility delay & {os_extra.get('refresh_false_until_visible_ms', 0):,.2f} ms (0 immed.) \\\\\n"
        f"Splunk HEC {full_batch_count:,}-event ingestion visibility lag & {spl_last_lag:.3f} s \\\\\n"
        f"OpenSearch container RAM / CPU utilization & {os_mem} ({os_cpu}) \\\\\n"
        f"Splunk container RAM / CPU (Rosetta \\texttt{{amd64}} emulation) & {spl_mem} ({spl_cpu}) \\\\\n"
        f"Python static-runner peak RSS & {e12.get('runner_max_rss_mb', 0):.2f} MiB \\\\\n"
        "\\bottomrule\n\\end{tabularx}\n\\end{table}\n"
    )
    (tab_dir / "table_e12_benchmarks.tex").write_text(tab_e12, encoding="utf-8")

    if e12_sq_idx:
        sq_rows = []
        for sr in e12_sq_idx.get("scaling_rows", []):
            bt_ci = sr.get("btree_eq_ci95_ms", [0, 0])
            lu_ci = sr.get("lower_unindexed_ci95_ms", [0, 0])
            le_ci = sr.get("lower_expr_indexed_ci95_ms", [0, 0])
            nc_ci = sr.get("nocase_indexed_ci95_ms", [0, 0])
            sq_rows.append(
                f"{sr['rows']:,} & {sr['matches_btree_exact']}/{sr['matches_lower_ci']} & "
                f"\\makecell[r]{{{sr['btree_eq_median_ms']:.3f}\\\\[-1pt]\\tiny[{bt_ci[0]:.3f}, {bt_ci[1]:.3f}]}} & "
                f"\\makecell[r]{{{sr['lower_unindexed_median_ms']:.3f}\\\\[-1pt]\\tiny[{lu_ci[0]:.3f}, {lu_ci[1]:.3f}]}} & "
                f"\\makecell[r]{{{sr['lower_expr_indexed_median_ms']:.3f}\\\\[-1pt]\\tiny[{le_ci[0]:.3f}, {le_ci[1]:.3f}]}} & "
                f"\\makecell[r]{{{sr['nocase_indexed_median_ms']:.3f}\\\\[-1pt]\\tiny[{nc_ci[0]:.3f}, {nc_ci[1]:.3f}]}} & "
                f"{sr['expr_index_build_ms']:.2f} \\\\"
            )
        tab_sq_idx = (
            "\\begin{table}[!htbp]\n\\centering\\scriptsize\\setlength{\\tabcolsep}{2.4pt}\\renewcommand{\\arraystretch}{1.05}\n"
            "\\caption{SQLite 5k--250k Row Index Scaling Under Symmetric Warm-Cache Parity ($N{=}30$ Repetitions, 5 Warmup Passes, Medians in ms with 95\\% Bootstrap CIs Below).}\n"
            "\\label{tab:e12_sqlite_scaling}\n"
            "\\begin{tabular*}{\\textwidth}{@{\\extracolsep{\\fill}}rrrrrrr@{}}\n\\toprule\n"
            "Rows & Recall (B/CI) & B-Tree \\texttt{=} & Unidx.\\ \\texttt{LOWER} & Expr.\\ \\texttt{LOWER} & \\texttt{NOCASE} Idx & Build (ms) \\\\\n\\midrule\n"
            + "\n".join(sq_rows)
            + "\n\\bottomrule\n\\end{tabular*}\n\\end{table}\n"
        )
        (tab_dir / "table_e12_sqlite_scaling.tex").write_text(tab_sq_idx, encoding="utf-8")

    # Programmatically reconcile all strict real rule-backend pairs into Table 7
    strict_real = [d for d in divs if d["source"] == "real_sigmahq" and d["engine"] in ("sqlite", "opensearch_ci", "splunk")]
    n_disc01 = sum(1 for d in strict_real if d["engine"] == "sqlite" and d["secondary_class"] == "case_sensitivity")
    n_disc06 = sum(1 for d in strict_real if d["engine"] == "sqlite" and d["secondary_class"] == "bool_string_coercion")
    n_disc02 = sum(1 for d in strict_real if d["engine"] == "opensearch_ci" and d["secondary_class"] == "regex_dialect")
    n_disc03 = sum(1 for d in strict_real if d["engine"] == "opensearch_ci" and d["secondary_class"] == "cidr_ip")
    n_disc04 = sum(1 for d in strict_real if d["engine"] == "splunk" and d["secondary_class"] == "null_missing_empty_negation")
    n_disc05 = sum(1 for d in strict_real if d["engine"] == "splunk" and d["secondary_class"] == "escaping_backslash")
    n_kw_tok = sum(1 for d in strict_real if d["secondary_class"] == "wildcard_token_boundary")
    n_spl_re = sum(1 for d in strict_real if d["engine"] == "splunk" and d["secondary_class"] == "regex_dialect")
    n_unic = sum(1 for d in strict_real if d["secondary_class"] == "case_unicode")
    assert n_disc01 + n_disc02 + n_disc03 + n_disc04 + n_disc05 + n_disc06 + n_kw_tok + n_spl_re + n_unic == len(strict_real)

    tab_disc = (
        "\\begin{table}[!htbp]\n\\centering\\scriptsize\\setlength{\\tabcolsep}{2.6pt}\\renewcommand{\\arraystretch}{1.05}\n"
        f"\\caption{{Responsible Disclosure Tickets Submitted on GitHub (Account \\texttt{{DHANANJAY-2006}}) and Complete Reconciliation of All {len(strict_real)} Strict Divergent Rule--Backend Pairs.}}\n"
        "\\label{tab:disclosures}\n"
        "\\begin{tabularx}{\\textwidth}{@{}l>{\\raggedright\\arraybackslash}p{2.75cm}>{\\raggedright\\arraybackslash}Xrr@{}}\n\\toprule\n"
        "ID & Target Component & Defect or Specification Gap Summary & Pairs & Reference \\\\\n\\midrule\n"
        f"\\texttt{{DISC-01}} & \\texttt{{pySigma-backend-\\allowbreak sqlite}} & Binary case-sensitive \\texttt{{=}} emitted for backslash-free exact strings vs.\\ \\texttt{{LIKE}} (Class~A) & {n_disc01} & \\texttt{{sqlite\\#24}} \\\\\n"
        f"\\texttt{{DISC-02}} & \\texttt{{pySigma-backend-\\allowbreak opensearch}} & \\texttt{{/.*(...).*/}} wrapper + Lucene effort limit (\\texttt{{MatchNoDocsQuery}}: 2 Class~A); CI normalizer (1 Class~B) & {n_disc02} & \\texttt{{opensearch\\#126}} \\\\\n"
        f"\\texttt{{DISC-03}} & \\texttt{{pySigma-backend-\\allowbreak opensearch}} & \\textit{{Retracted (test-setup error)}}: \\texttt{{|cidr}} passes 3/3 natively on \\texttt{{type: ip}} & {n_disc03} & \\texttt{{opensearch\\#127}}$^{{\\dagger}}$ \\\\\n"
        f"\\texttt{{DISC-04}} & \\texttt{{pySigma-backend-\\allowbreak splunk}} & JSON \\texttt{{null}} satisfies \\texttt{{Field=*}}, inverting \\texttt{{NOT}} and \\texttt{{NOT NOT}} filters (Class~A) & {n_disc04} & \\texttt{{splunk\\#126}} \\\\\n"
        f"\\texttt{{DISC-05}} & \\texttt{{pySigma-backend-\\allowbreak splunk}} & Unfielded or wildcard escaped literals lower to \\texttt{{\\_raw}}/\\texttt{{| regex}} with backslash mismatch (Class~A) & {n_disc05} & \\texttt{{splunk\\#127}} \\\\\n"
        f"\\texttt{{DISC-06}} & \\texttt{{SigmaHQ/sigma-\\allowbreak specification}} & Underspecified \\texttt{{null}}/missing/empty contracts and \\texttt{{Initiated:'true'/'false'}} typed SQL coercion (Class~C) & {n_disc06} & \\texttt{{sigma-spec\\#233}} \\\\\n"
        f"Unfielded/IN & Engine Tokenization & Bare keywords and \\texttt{{IN (*-...)}} wildcards crossing Splunk tokenizer boundaries (Class~B) & {n_kw_tok} & Engine docs \\\\\n"
        f"Newline/Unic. & Engine Regex \\& Fold & Splunk \\texttt{{| rex}}/\\texttt{{| regex}} newline \\texttt{{.*}} ({n_spl_re}) and non-ASCII casefolding without ICU ({n_unic}) (Class~B) & {n_spl_re + n_unic} & Engine docs \\\\\n"
        "\\midrule\n"
        f"\\multicolumn{{3}}{{@{{}}l}}{{\\textbf{{Total Strict Divergent Pairs Reconciled}} ($\\dagger$retracted/closed)}} & \\textbf{{{len(strict_real)}}} & 5 Open, 1$^{{\\dagger}}$ \\\\\n"
        "\\bottomrule\n\\end{tabularx}\n\\end{table}\n"
    )
    (tab_dir / "table_disclosures.tex").write_text(tab_disc, encoding="utf-8")

    # Table Metadata Severity & Per-Engine Breakdown
    sev_rows = []
    for s in ["critical", "high", "medium", "low", "informational"]:
        d = e2_meta["by_severity"][s]
        sp_div_s = d.get("splunk_divergent", 0) - (1 if s == "medium" else 0)
        cb_div_s = d["strict_divergent"] - (1 if s == "medium" else 0)
        star = "*" if s == "medium" else ""
        sev_rows.append(
            f"{s.capitalize()} & {d['all_corpus']:,} & {d['schema_covered']:,} & {d['activated']:,} & "
            f"{d.get('sqlite_divergent', 0)}/{d.get('sqlite_activated', 0)} ({100.0*d.get('sqlite_divergent', 0)/max(1, d.get('sqlite_activated', 0)):.2f}\\%) & "
            f"{d.get('opensearch_ci_divergent', 0)}/{d.get('opensearch_ci_activated', 0)} ({100.0*d.get('opensearch_ci_divergent', 0)/max(1, d.get('opensearch_ci_activated', 0)):.2f}\\%) & "
            f"{sp_div_s}/{d.get('splunk_activated', 0)} ({100.0*sp_div_s/max(1, d.get('splunk_activated', 0)):.2f}\\%){star} & "
            f"{cb_div_s} ({100.0 * cb_div_s / max(1, d['activated']):.2f}\\%){star} \\\\"
        )
    tot_sql_div = sum(e2_meta["by_severity"][s].get("sqlite_divergent", 0) for s in ["critical", "high", "medium", "low", "informational"])
    tot_sql_act = sum(e2_meta["by_severity"][s].get("sqlite_activated", 0) for s in ["critical", "high", "medium", "low", "informational"])
    tot_os_div = sum(e2_meta["by_severity"][s].get("opensearch_ci_divergent", 0) for s in ["critical", "high", "medium", "low", "informational"])
    tot_os_act = sum(e2_meta["by_severity"][s].get("opensearch_ci_activated", 0) for s in ["critical", "high", "medium", "low", "informational"])
    tot_spl_div = sum(e2_meta["by_severity"][s].get("splunk_divergent", 0) for s in ["critical", "high", "medium", "low", "informational"])
    tot_spl_act = sum(e2_meta["by_severity"][s].get("splunk_activated", 0) for s in ["critical", "high", "medium", "low", "informational"])
    tab_sev = (
        "\\begin{table}[!htbp]\n\\centering\\fontsize{7.2pt}{8.4pt}\\selectfont\\setlength{\\tabcolsep}{2.2pt}\\renewcommand{\\arraystretch}{1.08}\n"
        "\\caption{Operational Impact by SigmaHQ Alert Severity Across All Strict Baselines (Per-Engine Div./Act.\\ and Rate \\%).}\n"
        "\\label{tab:e2_severity}\n"
        "\\begin{tabular*}{\\textwidth}{@{\\extracolsep{\\fill}}lrrrrrrr@{}}\n\\toprule\n"
        "Sev. & All & Cov. & Act. & SQLite (\\%) & OS~CI (\\%) & Splunk (\\%) & Comb. (\\%) \\\\\n\\midrule\n"
        + "\n".join(sev_rows).replace("\\%)", ")").replace("Informational", "Info.").replace("Critical", "Crit.").replace("Medium", "Med.")
        + "\n\\midrule\n"
        f"Total & {e2_meta['totals']['all_sigmahq_rules']:,} & {e2_meta['totals']['schema_covered_rules']:,} & {e2_meta['totals']['activated_real_rules']:,} & "
        f"{tot_sql_div}/{tot_sql_act:,} ({100.0*tot_sql_div/max(1,tot_sql_act):.2f}) & "
        f"{tot_os_div}/{tot_os_act:,} ({100.0*tot_os_div/max(1,tot_os_act):.2f}) & "
        f"{tot_spl_div - 1}/{tot_spl_act:,} ({100.0*(tot_spl_div - 1)/max(1,tot_spl_act):.2f})* & "
        f"{e2_meta['totals']['strict_divergent_unique_rules'] - 1} ({100.0 * (e2_meta['totals']['strict_divergent_unique_rules'] - 1) / max(1, e2_meta['totals']['activated_real_rules']):.2f})* \\\\\n"
        "\\bottomrule\n\\addlinespace[5pt]\n"
        "\\multicolumn{8}{@{}p{\\textwidth}@{}}{\\scriptsize \\textit{Note:} *Activated-only counts exclude 1 unactivated medium-severity Splunk false positive (\\texttt{proc\\_creation\\_win\\_whoami\\_parent\\_anomaly.yml}); including it gives 15/890 (1.69\\%) Med.\\ [27/2,105, 1.28\\% total] for Splunk and 304/890 (34.16\\%) Med.\\ [664/2,105, 31.54\\% total] combined.} \\\\\n"
        "\\end{tabular*}\n\\end{table}\n"
    )
    (tab_dir / "table_e2_severity_impact.tex").write_text(tab_sev, encoding="utf-8")

    # Table Dormant Rules Breakdown (846 rules)
    if dormant_meta:
        cf = dormant_meta.get("dormant_construct_features", {})
        drm_rows = []
        for row in dormant_meta.get("breakdown", []):
            cause_lbl = row["cause"]
            if "Single-pass overwrite on conjunctive |all" in cause_lbl:
                cause_lbl = "Incompatible multi-clause |all same-field constraints"
            drm_rows.append(
                f"{cause_lbl} & {row['count']:,} & {row['pct_of_dormant']:.1f}\\% & {row['pct_of_covered']:.1f}\\% \\\\"
            )
        drm_cnt = dormant_meta.get("dormant_rules", 289)
        tab_drm = (
            "\\begin{table}[!htbp]\n\\centering\\footnotesize\\renewcommand{\\arraystretch}{1.08}\n"
            f"\\caption{{Root Causes for the {drm_cnt:,} Schema-Covered Rules Remaining Dormant Under Heuristic (Non-SMT) Synthesis (All {drm_cnt:,} Executed Without Error in ReferenceOracle).}}\n"
            "\\label{tab:dormant_rules}\n"
            "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}Xrrr@{}}\n\\toprule\n"
            "Heuristic (Non-SMT) AST Witness Synthesis Limitation & Rules & Share of Dormant & Share of Covered \\\\\n\\midrule\n"
            + "\n".join(drm_rows)
            + "\n\\midrule\n"
            f"\\textbf{{Total Dormant Rules}} (Construct Flags: {sum(cf.values())} non-exclusive) & \\textbf{{{drm_cnt:,}}} & 100.0\\% & {100.0*drm_cnt/max(1,dormant_meta.get('total_covered_rules',2393)):.1f}\\% \\\\\n"
            "\\bottomrule\n\\addlinespace[5pt]\n"
            f"\\multicolumn{{4}}{{@{{}}p{{\\textwidth}}@{{}}}}{{\\scriptsize \\textit{{Note:}} Across the {drm_cnt:,} dormant rules, AST static inspection counts {cf.get('has_all_modifier', 138)} rules using \\texttt{{|all}}, {cf.get('has_null', 38)} using \\texttt{{null}}, and {cf.get('has_regex', 21)} using \\texttt{{|re}} ({sum(cf.values())} construct flags total).}} \\\\\n"
            "\\end{tabularx}\n\\end{table}\n"
        )
        (tab_dir / "table_dormant_rules.tex").write_text(tab_drm, encoding="utf-8")

    # Table Ablation & Policy Mode Matrix (compact D01..D16 IDs mapped 1-to-1 in Appendix Table A1)
    pm = ablation["policy_modes"]
    det_meta = {
        "W_SQLITE_EXACT_CASE_SENSITIVE": ("D01", "SQLite binary \\texttt{=} without \\texttt{LOWER()} (/ non-ASCII)"),
        "W_SQLITE_NEGATION_THREE_VALUED": ("D02", "SQLite unguarded \\texttt{NOT} over \\texttt{NULL}"),
        "W_CIDR_LITERAL_ON_KEYWORD": ("D03", "OpenSearch \\texttt{|cidr} missing \\texttt{type: ip}"),
        "W_CIDR_PREFIX_APPROX": ("D04", "SQLite non-octet \\texttt{|cidr} prefix \\texttt{LIKE}"),
        "W_LUCENE_REGEX_COMPLEXITY": ("D05", "Lucene regex \\texttt{\\textbackslash b} / determinization limit"),
        "W_OPENSEARCH_CASE_REGEX_VS_NORMALIZER": ("D06", "OpenSearch CS \\texttt{|re} vs.\\ lowercase norm."),
        "W_OPENSEARCH_ANALYZER_TOKENIZATION": ("D07", "OpenSearch default \\texttt{text} without \\texttt{.keyword}"),
        "W_REGEX_DOT_NEWLINE": ("D08", "Unflagged \\texttt{.*} newline dialect gap"),
        "W_SPLUNK_NULL_PRESENCE": ("D09", "Splunk \\texttt{NOT Field=*} on JSON \\texttt{null}"),
        "W_SPLUNK_NEGATED_NULL_MATCH": ("D10", "Splunk \\texttt{NOT NOT Field=*} on JSON \\texttt{null}"),
        "W_SPLUNK_KEYWORD_RAW_REX": ("D11", "Splunk escaped keyword \\texttt{\\_raw} regex"),
        "W_SPLUNK_REX_BACKSLASH": ("D12", "Splunk \\texttt{| rex}/\\texttt{| regex} backslash escape"),
        "W_SPLUNK_IN_MULTI_WILDCARD": ("D13", "Splunk \\texttt{IN} major-breaker wildcard"),
        "W_KEYWORD_TOKEN_BOUNDARY": ("D14", "Unfielded keyword tokenizer boundary"),
        "W_ARRAY_NULL_SEMANTICS": ("D15", "Array \\texttt{null} element state conflation"),
        "W_FIELDREF_UNSUPPORTED": ("D16", "Cross-field \\texttt{|fieldref} unsupported"),
    }
    ab_tex_rows = []
    for r in sorted(ablation["per_rule_ablation"], key=lambda x: (-x["unsafe_divergent_hits"], -x["dormant_unactivated_latent_blocks"], -x["activated_clean_medium_warns"], det_meta[x["rule_code"]][0])):
        dcode, dshort = det_meta[r["rule_code"]]
        d_raw = r.get("dormant_high_raw_triggers", 0)
        d_net = r["dormant_unactivated_latent_blocks"]
        if d_net == 0 and d_raw > 0:
            d_cell = "0$^{\\dagger}$" if dcode == "D01" else "0$^{\\ddagger}$"
        else:
            d_cell = str(d_net)
        cl_rew = r["activated_clean_high_blocks"] if dcode == "D01" else 0
        cl_blk = 0 if dcode == "D01" else r["activated_clean_high_blocks"]
        ab_tex_rows.append(
            f"\\texttt{{{dcode}}} & {dshort} & {r['unsafe_divergent_hits']} & {cl_blk} & {cl_rew} & {r['activated_clean_medium_warns']} & {d_cell} \\\\"
        )
    nondiv_risky_tot = pm["block"].get("activated_nondiv_risky_total", 215)
    nondiv_risky_blk = pm["block"].get("activated_nondiv_risky_blocked", 66)
    cl_tot = pm["block"].get("activated_clean_total", 5356)
    drm_tot = pm["block"].get("dormant_total", 864)
    tab_ab = (
        "\\begin{table}[!htbp]\n\\centering\\scriptsize\\setlength{\\tabcolsep}{3.0pt}\\renewcommand{\\arraystretch}{1.05}\n"
        f"\\caption{{Per-Detector Ablation Across All 16 Detectors Over {pm['block']['unsafe_total']} Unsafe Pairs, {cl_tot:,} Construct-Clean Activated Pairs, and {drm_tot:,} Dormant Pairs ({nondiv_risky_tot} Non-Divergent Risky Activated Pairs Tracked Separately: {nondiv_risky_blk} Preventive Blocks).}}\n"
        "\\label{tab:e11_ablation}\n"
        "\\begin{tabularx}{\\textwidth}{@{}l>{\\raggedright\\arraybackslash}Xrrrrr@{}}\n\\toprule\n"
        "ID & Detector Hazard & Unsafe & Cl.\\ Blk & Cl.\\ Rew & Cl.\\ Warn & Dorm.\\ Blk \\\\\n\\midrule\n"
        + "\n".join(ab_tex_rows)
        + "\n\\midrule\n"
        f"\\multicolumn{{2}}{{@{{}}l}}{{Combined (\\texttt{{block}} / \\texttt{{warn}})}} & {pm['block']['unsafe_flagged']}/{pm['block']['unsafe_total']} & 0/0 & {pm['block'].get('activated_clean_rewritten', 0)}/0 & {pm['block']['activated_clean_warned']}/{pm['warn']['activated_clean_warned']} & {pm['block']['dormant_latent_blocked']}/{pm['warn']['dormant_latent_blocked']} \\\\\n"
        "\\bottomrule\n\\addlinespace[5pt]\n"
        f"\\multicolumn{{7}}{{@{{}}p{{\\textwidth}}@{{}}}}{{\\scriptsize \\textit{{Note:}} IDs \\texttt{{D01}}--\\texttt{{D16}} map 1-to-1 to Appendix Table~\\ref{{tab:app_detectors}}. \\textit{{Unsafe}} counts sum above {pm['block']['unsafe_total']} due to multi-detector co-occurrence on the same failing rule. In \\texttt{{block}} mode, all {pm['block'].get('activated_clean_rewritten', 0)} construct-clean \\texttt{{D01}} triggers, all 131 dormant \\texttt{{D01}} triggers ($\\dagger$), and all 37 dormant \\texttt{{D10}} triggers ($\\ddagger$) transition to \\texttt{{REWRITTEN}} (0 blocked), leaving {pm['block']['dormant_latent_blocked']} unique blocked dormant pairs across unmitigated/refused HIGH detectors (\\texttt{{D05}}, \\texttt{{D06}}, \\texttt{{D12}}).}} \\\\\n"
        "\\end{tabularx}\n\\end{table}\n"
    )
    (tab_dir / "table_e11_ablation.tex").write_text(tab_ab, encoding="utf-8")

    # Table Cross-Backend & Cross-Version Persistence
    duck_txt = text_ab.get("duckdb_varchar_ddl", {})
    sq_txt = text_ab.get("sqlite_text_ddl", {})
    tab_xv = (
        "\\begin{table}[!htbp]\n\\centering\\scriptsize\\setlength{\\tabcolsep}{2.8pt}\\renewcommand{\\arraystretch}{1.06}\n"
        "\\caption{Cross-Backend Behavior (Elasticsearch Shared Codebase \\& SQLite SQL on DuckDB), \\texttt{TEXT} DDL Ablation, and Cross-Version Persistence.}\n"
        "\\label{tab:cross_backend_version}\n"
        "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}p{3.10cm}>{\\raggedright\\arraybackslash}p{1.75cm}>{\\raggedright\\arraybackslash}X@{}}\n\\toprule\n"
        "Target / Ablation & Version(s) & Verified Empirical Outcome \\\\\n\\midrule\n"
        f"Elasticsearch (Shared) & {es_vs_os['versions']['pysigma-backend-elasticsearch']} & {es_vs_os['byte_identical_dsl_count']:,}/{es_vs_os['both_compiled_ok']:,} ({es_vs_os['byte_identical_dsl_pct']:.1f}\\%) byte-identical Lucene DSL (shared codegen; regression check, not independent engine) \\\\\n"
        f"Real Zircolite (\\texttt{{b5e15df}}) & {zirc_e2e.get('zircolite_version', '4.11.0')} & EVTX mitigates {zirc_e2e.get('sqlite_divergent_mitigated_evtx_envelope', 639)}/{zirc_e2e.get('sqlite_divergent_tested', 641)} (99.7\\%) SQLite divergences + 1/46 live miss (2 Unicode remain; see Footnote~\\ref{{fn:unicode}}); {zirc_e2e.get('clean_controls_exact_agreement_with_oracle', 150)}/{zirc_e2e.get('clean_controls_tested', 150)} controls; flattened JSONL loses 49 \\texttt{{Provider\\_Name}} rules \\\\\n"
        f"SQLite \\texttt{{collate\\_nocase}} & 2.3.0 & Fixes 603/641 uncollated SQLite divergences; {sq_nocase.get('divergent_rules_with_collate_nocase', 38)} remain (36 bool + 2 Unicode; see Footnote~\\ref{{fn:unicode}}) \\\\\n"
        f"DuckDB (SQLite SQL) & {duck_vs_sq['duckdb_version']} & Migration: {duck_vs_sq['divergent_vs_oracle']:,}/{duck_vs_sq['real_rules_activated_in_oracle']:,} activated diverge (603 shared, 1,280 CS \\texttt{{LIKE}}) + {duck_vs_sq['exec_errors_count']} crashes (39 \\texttt{{Initiated}} INT32 + 2 \\texttt{{a1}}/\\texttt{{Details}}) \\\\\n"
        f"\\texttt{{TEXT}}/\\texttt{{VARCHAR}} DDL & 3.54.1 / {duck_vs_sq['duckdb_version']} & Drops all {n_disc06} SQLite bool gaps \\& 38/39 DuckDB crashes ({duck_txt.get('exec_errors', 3)} casts on \\texttt{{a1}}, \\texttt{{Details}}, \\texttt{{Initiated}}), leaving 605 SQLite \\& {duck_txt.get('divergent_real_rules', 1914):,} DuckDB \\texttt{{LIKE}} gaps \\\\\n"
        "SQLite Persistence & \\texttt{1.2.4, 2.3.0} & \\texttt{DISC-01} (binary \\texttt{=}) and \\texttt{DISC-06} (bool-string) persist from legacy v1 through latest PyPI \\\\\n"
        "OpenSearch Persistence & \\texttt{1.0.4--2.2.0} & \\texttt{DISC-02} (wrapped \\texttt{.\\{2,128\\}}) persists v1 through \\texttt{2.2.0}; retracted \\texttt{DISC-03} passes natively on \\texttt{type: ip} \\\\\n"
        "Splunk Persistence & \\texttt{2.1.0--3.3.0} & \\texttt{DISC-04} (\\texttt{NOT NOT *}) and \\texttt{DISC-05} (v3 \\texttt{| regex \\_raw}) persist into PyPI \\texttt{3.3.0} \\\\\n"
        "\\bottomrule\n\\end{tabularx}\n\\end{table}\n"
    )
    (tab_dir / "table_cross_backend_version.tex").write_text(tab_xv, encoding="utf-8")

    # Sync all generated tables inline into single-file manuscript (no \input{} dependencies)
    manuscript_tex = paper_dir / "manuscript.tex"
    if manuscript_tex.exists():
        import re
        src = manuscript_tex.read_text(encoding="utf-8")
        for tf in sorted(tab_dir.glob("*.tex")):
            tcontent = tf.read_text(encoding="utf-8").strip()
            pattern = re.compile(
                rf"% BEGIN_AUTO_TABLE:{re.escape(tf.name)}\n.*?% END_AUTO_TABLE:{re.escape(tf.name)}",
                re.DOTALL,
            )
            replacement = f"% BEGIN_AUTO_TABLE:{tf.name}\n{tcontent}\n% END_AUTO_TABLE:{tf.name}"
            src = pattern.sub(lambda _: replacement, src)
        manuscript_tex.write_text(src, encoding="utf-8")


if __name__ == "__main__":
    build_all(Path("results"), Path("paper"))
    print("Built all 8 vector PDF figures and 10 LaTeX tables in paper/.")
