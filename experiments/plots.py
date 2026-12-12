"""Publication-ready plotting and statistical reporting for ``secure-platoon``.

Reads experiment CSVs from ``results/``, exports 300-dpi PNG and PDF figures
into ``results/figures/``, prints a Markdown summary table across configs,
and reports paired Wilcoxon signed-rank tests comparing ``none`` vs. ``full``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

import matplotlib
import numpy as np
import pandas as pd
from scipy import stats

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

CONFIG_ORDER = ["none", "crypto", "crypto_ids", "full"]
PALETTE = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd"]


def _save_fig(fig: plt.Figure, fig_dir: Path, stem: str, *, quick: bool = False) -> list[Path]:
    """Save a figure as 300-dpi PNG (and PDF unless ``quick``), then close it."""
    fig_dir.mkdir(parents=True, exist_ok=True)
    png_path = fig_dir / f"{stem}.png"
    fig.savefig(png_path, dpi=150 if quick else 300, bbox_inches="tight")
    saved = [png_path]
    if not quick:
        pdf_path = fig_dir / f"{stem}.pdf"
        fig.savefig(pdf_path, bbox_inches="tight")
        saved.append(pdf_path)
    plt.close(fig)
    return saved


def _mean_ci95(values: np.ndarray) -> tuple[float, float]:
    """Return sample mean and 95% t-interval half-width."""
    clean = values[~np.isnan(values)]
    if len(clean) == 0:
        return float("nan"), 0.0
    mean = float(np.mean(clean))
    if len(clean) == 1:
        return mean, 0.0
    sem = float(np.std(clean, ddof=1) / np.sqrt(len(clean)))
    t_crit = float(stats.t.ppf(0.975, df=len(clean) - 1))
    return mean, t_crit * sem


def _plot_collisions_and_min_gap(summary_df: pd.DataFrame, fig_dir: Path) -> list[Path]:
    """Plot mean +/- 95% CI for collisions and headline safety metric across configs."""
    use_worst = "worst_spacing_error" in summary_df.columns
    safety_col = "worst_spacing_error" if use_worst else "min_gap"
    safety_ylabel = "Worst Spacing Error (m)" if use_worst else "Minimum Inter-Vehicle Gap (m)"
    safety_title = "Worst Spacing Error by Config (Mean +/- 95% CI)" if use_worst else "Min Gap by Config (Mean +/- 95% CI)"

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.2))
    col_means, col_cis, gap_means, gap_cis = [], [], [], []
    for cfg in CONFIG_ORDER:
        sub = summary_df[summary_df["config"] == cfg]
        cm, cc = _mean_ci95(sub["collisions"].to_numpy(dtype=float))
        gm, gc = _mean_ci95(sub[safety_col].to_numpy(dtype=float))
        col_means.append(cm)
        col_cis.append(cc)
        gap_means.append(gm)
        gap_cis.append(gc)

    x = np.arange(len(CONFIG_ORDER))
    ax1.bar(x, col_means, yerr=col_cis, capsize=4, color=PALETTE[:4], alpha=0.9)
    ax1.set_xticks(x, CONFIG_ORDER)
    ax1.set(xlabel="Configuration", ylabel="Collisions (count)", title="Collisions by Config (Mean +/- 95% CI)")
    ax1.grid(True, axis="y", alpha=0.3)

    ax2.bar(x, gap_means, yerr=gap_cis, capsize=4, color=PALETTE[:4], alpha=0.9)
    ax2.set_xticks(x, CONFIG_ORDER)
    ax2.set(xlabel="Configuration", ylabel=safety_ylabel, title=safety_title)
    ax2.grid(True, axis="y", alpha=0.3)

    fig.tight_layout()
    return _save_fig(fig, fig_dir, "collisions_and_min_gap")


def _plot_spacing_rms_boxplot(summary_df: pd.DataFrame, fig_dir: Path) -> list[Path]:
    """Plot spacing-error RMS distributions by config as a box plot."""
    data = [
        summary_df.loc[summary_df["config"] == cfg, "spacing_error_rms"].dropna().to_numpy(dtype=float)
        for cfg in CONFIG_ORDER
    ]
    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    bp = ax.boxplot(data, tick_labels=CONFIG_ORDER, patch_artist=True)
    for patch, color in zip(bp["boxes"], PALETTE[:4]):
        patch.set_facecolor(color)
        patch.set_alpha(0.65)
    ax.set(xlabel="Configuration", ylabel="Spacing-Error RMS (m)", title="Spacing-Error RMS Distribution by Config")
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    return _save_fig(fig, fig_dir, "spacing_error_rms_boxplot")


def _plot_detection_latency(summary_df: pd.DataFrame, fig_dir: Path) -> list[Path]:
    """Plot IDS detection latency (s) per attack type across IDS-enabled runs."""
    ids_df = summary_df[summary_df["config"].isin(["crypto_ids", "full"])]
    attack_types = ["dos", "deception", "replay"]
    if "latency_insider_s" in ids_df.columns and ids_df["latency_insider_s"].notna().any():
        attack_types.append("insider")
    means, cis = [], []
    for atype in attack_types:
        vals = ids_df[f"latency_{atype}_s"].to_numpy(dtype=float)
        m, c = _mean_ci95(vals)
        means.append(m)
        cis.append(c)

    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    x = np.arange(len(attack_types))
    colors = [PALETTE[3], PALETTE[1], PALETTE[4], "#e377c2"][: len(attack_types)]
    bars = ax.bar(x, means, yerr=cis, capsize=4, color=colors, alpha=0.9)
    ax.bar_label(bars, fmt="%.3f s", padding=4, fontsize=8)
    ax.set_xticks(x, attack_types)
    ax.set(xlabel="Attack Type", ylabel="Detection Latency (s)", title="IDS Detection Latency by Attack Type (Mean +/- 95% CI)")
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    return _save_fig(fig, fig_dir, "detection_latency_by_attack")


def _plot_verify_scaling(
    scaling_df: pd.DataFrame,
    fig_dir: Path,
    *,
    quick: bool = False,
) -> list[Path]:
    """Plot sign, full-pipeline verify, and parallel batch verify with 95% CI."""
    fig, ax = plt.subplots(figsize=(7.4, 4.4))
    sizes = scaling_df["platoon_size"]
    if "sign_total_ms" in scaling_df.columns:
        ax.errorbar(
            sizes,
            scaling_df["sign_total_ms"],
            yerr=scaling_df.get("sign_total_ci95_ms"),
            marker="^",
            capsize=3,
            color=PALETTE[1],
            label="Ed25519 Sign",
        )
    ax.errorbar(
        sizes,
        scaling_df["seq_total_ms"],
        yerr=scaling_df.get("seq_total_ci95_ms"),
        marker="o",
        capsize=3,
        color=PALETTE[0],
        label="Full-Pipeline Verify (Seq)",
    )
    ax.errorbar(
        sizes,
        scaling_df["batch_total_ms"],
        yerr=scaling_df.get("batch_total_ci95_ms"),
        marker="s",
        capsize=3,
        color=PALETTE[2],
        label="Parallel Batch Verify",
    )
    rep_note = f" ({int(scaling_df['repeats'].iloc[0])} repeats, +/- 95% CI)" if "repeats" in scaling_df.columns else ""
    ax.set(
        xlabel="Platoon Size (vehicles)",
        ylabel="Total Time per Batch (ms)",
        title=f"Crypto Microbenchmark Scaling{rep_note}",
    )
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    return _save_fig(fig, fig_dir, "verify_time_scaling", quick=quick)


def _plot_intensity_sweep(
    sweep_df: pd.DataFrame,
    fig_dir: Path,
    *,
    quick: bool = False,
) -> list[Path]:
    """Plot collision rate and worst spacing error vs. bias_accel intensity."""
    intensities = sorted(sweep_df["bias_accel"].unique())
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.3))
    markers = ["o", "s", "^", "D"]

    for idx, cfg in enumerate(CONFIG_ORDER):
        sub_cfg = sweep_df[sweep_df["config"] == cfg]
        if sub_cfg.empty:
            continue
        col_rates, col_cis, err_means, err_cis = [], [], [], []
        for b in intensities:
            sub_b = sub_cfg[sub_cfg["bias_accel"] == b]
            rate_vals = (
                sub_b["had_collision"].to_numpy(dtype=float) * 100.0
                if "had_collision" in sub_b.columns
                else (sub_b["collisions"].to_numpy(dtype=float) > 0).astype(float) * 100.0
            )
            rm, rc = _mean_ci95(rate_vals)
            em, ec = _mean_ci95(sub_b["worst_spacing_error"].to_numpy(dtype=float))
            col_rates.append(rm)
            col_cis.append(rc)
            err_means.append(em)
            err_cis.append(ec)

        ax1.errorbar(intensities, col_rates, yerr=col_cis, marker=markers[idx], capsize=3, color=PALETTE[idx], label=cfg)
        ax2.errorbar(intensities, err_means, yerr=err_cis, marker=markers[idx], capsize=3, color=PALETTE[idx], label=cfg)

    ax1.set(
        xlabel="Attack Intensity bias_accel (m/s^2)",
        ylabel="Collision Rate (%)",
        title="Collision Rate vs. Attack Intensity",
    )
    ax1.set_xticks(intensities)
    ax1.set_ylim(-5, 105)
    ax1.grid(True, alpha=0.3)
    ax1.legend()

    ax2.set(
        xlabel="Attack Intensity bias_accel (m/s^2)",
        ylabel="Worst Spacing Error (m)",
        title="Worst Spacing Error vs. Attack Intensity",
    )
    ax2.set_xticks(intensities)
    ax2.grid(True, alpha=0.3)
    ax2.legend()

    fig.tight_layout()
    return _save_fig(fig, fig_dir, "intensity_sweep", quick=quick)


def _plot_per_attack_comparison(
    per_atk_df: pd.DataFrame,
    fig_dir: Path,
    *,
    quick: bool = False,
) -> list[Path]:
    """Plot grouped bar comparison across standalone attack types and configs."""
    attack_order = [a for a in ("dos", "deception", "replay", "insider") if a in set(per_atk_df["attack_type"])]
    if not attack_order:
        return []
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.4))
    x = np.arange(len(attack_order))
    width = 0.19

    for idx, cfg in enumerate(CONFIG_ORDER):
        offset = (idx - 1.5) * width
        err_means, err_cis, rms_means, rms_cis = [], [], [], []
        for atype in attack_order:
            sub = per_atk_df[(per_atk_df["attack_type"] == atype) & (per_atk_df["config"] == cfg)]
            em, ec = _mean_ci95(sub["worst_spacing_error"].to_numpy(dtype=float))
            rm, rc = _mean_ci95(sub["spacing_error_rms"].to_numpy(dtype=float))
            err_means.append(em)
            err_cis.append(ec)
            rms_means.append(rm)
            rms_cis.append(rc)
        ax1.bar(x + offset, err_means, width=width, yerr=err_cis, capsize=3, color=PALETTE[idx], alpha=0.9, label=cfg)
        ax2.bar(x + offset, rms_means, width=width, yerr=rms_cis, capsize=3, color=PALETTE[idx], alpha=0.9, label=cfg)

    ax1.set_xticks(x, attack_order)
    ax1.set(xlabel="Standalone Attack Type", ylabel="Worst Spacing Error (m)", title="Worst Spacing Error by Attack & Config")
    ax1.grid(True, axis="y", alpha=0.3)
    ax1.legend()

    ax2.set_xticks(x, attack_order)
    ax2.set(xlabel="Standalone Attack Type", ylabel="Spacing-Error RMS (m)", title="Spacing-Error RMS by Attack & Config")
    ax2.grid(True, axis="y", alpha=0.3)
    ax2.legend()

    fig.tight_layout()
    return _save_fig(fig, fig_dir, "per_attack_comparison", quick=quick)


def _plot_beacon_overhead(summary_df: pd.DataFrame, fig_dir: Path) -> list[Path]:
    """Plot wire bytes per beacon for unsecured vs. secured modes."""
    unsec = float(summary_df.loc[summary_df["config"] == "none", "bytes_per_beacon"].iloc[0])
    sec_df = summary_df[summary_df["config"] == "full"]
    cacc_sec = float(sec_df["bytes_per_beacon"].iloc[0])
    leader_sealed = float(sec_df["sealed_bytes_per_beacon"].iloc[0])

    labels = ["Unsecured Beacon\n(raw struct)", "Secured CACC\n(Ed25519 + Cert)", "Secured Leader-Bound\n(X25519 + AES-GCM)"]
    vals = [unsec, cacc_sec, leader_sealed]
    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    bars = ax.bar(labels, vals, color=[PALETTE[0], PALETTE[1], PALETTE[4]], alpha=0.9)
    ax.bar_label(bars, fmt="%d B", padding=3, fontsize=9)
    ax.set(xlabel="Beacon Path / Mode", ylabel="Wire Size (bytes/beacon)", title="Communication Overhead: Secured vs. Unsecured Beacon")
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    return _save_fig(fig, fig_dir, "beacon_overhead")


def _plot_network_profiles(net_df: pd.DataFrame, fig_dir: Path) -> list[Path]:
    """Plot 6G vs. DSRC performance metrics under ``full`` defense."""
    profiles = ["6g", "dsrc"]
    fig, axes = plt.subplots(1, 3, figsize=(12.0, 4.0))
    safety_spec = (
        ("worst_spacing_error", "Worst Spacing Error (m)", "Worst Spacing Error")
        if "worst_spacing_error" in net_df.columns
        else ("min_gap", "Min Gap (m)", "Minimum Gap")
    )
    third_spec = (
        ("fallback_duty_cycle_pct", "ACC Duty Cycle (%)", "Fallback Duty Cycle")
        if "fallback_duty_cycle_pct" in net_df.columns
        else ("pdr", "Packet Delivery Ratio (fraction)", "Packet Delivery Ratio")
    )
    specs = [
        safety_spec,
        ("spacing_error_rms", "Spacing-Error RMS (m)", "Spacing-Error RMS"),
        third_spec,
    ]
    x = np.arange(len(profiles))
    for ax, (col, ylabel, title) in zip(axes, specs):
        means, cis = [], []
        for p in profiles:
            m, c = _mean_ci95(net_df.loc[net_df["profile"] == p, col].to_numpy(dtype=float))
            means.append(m)
            cis.append(c)
        ax.bar(x, means, yerr=cis, capsize=4, color=[PALETTE[0], PALETTE[1]], alpha=0.9)
        ax.set_xticks(x, ["6G", "DSRC"])
        ax.set(xlabel="V2X Profile", ylabel=ylabel, title=title)
        ax.grid(True, axis="y", alpha=0.3)

    fig.tight_layout()
    return _save_fig(fig, fig_dir, "network_6g_vs_dsrc")


def print_summary_and_wilcoxon(summary_df: pd.DataFrame) -> None:
    """Print Markdown summary table and paired Wilcoxon tests (``none`` vs. ``full``)."""
    has_step8 = "worst_spacing_error" in summary_df.columns
    rows = []
    for cfg in CONFIG_ORDER:
        sub = summary_df[summary_df["config"] == cfg]
        item: dict[str, object] = {
            "config": cfg,
            "n": len(sub),
            "collisions": f"{sub['collisions'].mean():.2f} +/- {sub['collisions'].std(ddof=0):.2f}",
        }
        if has_step8:
            item["worst_err_m"] = f"{sub['worst_spacing_error'].mean():.3f}"
            item["min_thw_s"] = f"{sub['min_time_headway_s'].mean():.3f}"
            item["atk_min_gap_m"] = f"{sub['attack_window_min_gap_m'].mean():.3f}"
        item["rms_err_m"] = f"{sub['spacing_error_rms'].mean():.4f} +/- {sub['spacing_error_rms'].std(ddof=0):.4f}"
        if "fallback_duty_cycle_pct" in sub.columns:
            item["acc_duty_%"] = f"{sub['fallback_duty_cycle_pct'].mean():.1f}%"
        item["tpr"] = f"{sub['tpr'].mean():.3f}" if sub["tpr"].notna().any() else "N/A"
        item["clean_fp_min"] = (
            f"{sub['clean_fp_per_min'].mean():.3f}"
            if "clean_fp_per_min" in sub.columns and sub["clean_fp_per_min"].notna().any()
            else "N/A"
        )
        item["bytes"] = f"{sub['bytes_per_beacon'].mean():.0f}"
        rows.append(item)
    print("\n### Summary Table across Configurations\n")
    df_tbl = pd.DataFrame(rows)
    headers = list(df_tbl.columns)
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join("---" for _ in headers) + " |")
    for r in df_tbl.itertuples(index=False):
        print("| " + " | ".join(str(v) for v in r) + " |")

    none_df = summary_df[summary_df["config"] == "none"].sort_values("seed")
    full_df = summary_df[summary_df["config"] == "full"].sort_values("seed")
    merged = pd.merge(none_df, full_df, on="seed", suffixes=("_none", "_full"))

    print(f"\n### Paired Wilcoxon Signed-Rank Tests (`none` vs. `full`, n={len(merged)} seeds)\n")
    wilcoxon_specs = [("collisions", "Collisions")]
    if has_step8:
        wilcoxon_specs.extend([
            ("worst_spacing_error", "Worst Spacing Error (m)"),
            ("min_time_headway_s", "Min Time Headway (s)"),
            ("attack_window_min_gap_m", "Attack-Window Min Gap (m)"),
        ])
    else:
        wilcoxon_specs.append(("min_gap", "Min Gap (m)"))
    wilcoxon_specs.append(("spacing_error_rms", "Spacing-Error RMS (m)"))
    for metric, label in wilcoxon_specs:
        x = merged[f"{metric}_none"].to_numpy(dtype=float)
        y = merged[f"{metric}_full"].to_numpy(dtype=float)
        diff = y - x
        if np.allclose(diff, 0.0):
            print(f"- **{label}**: all paired differences are 0 (stat=0.0, p=1.0000) -> NOT significant.")
            continue
        stat, p_val = stats.wilcoxon(x, y)
        sig = "significant (p < 0.05)" if p_val < 0.05 else "NOT statistically significant (p >= 0.05)"
        print(
            f"- **{label}**: median_none={np.median(x):.4f}, median_full={np.median(y):.4f}, "
            f"W={stat:.3f}, p={p_val:.4f} -> {sig}."
        )


def print_crypto_scaling_table(scaling_df: pd.DataFrame) -> None:
    """Print mean +/- 95% CI table for sign, full-pipeline verify, and parallel batch verify."""
    if "sign_per_msg_ms" not in scaling_df.columns:
        return
    print("\n### Crypto Microbenchmark (Mean +/- 95% CI per message, ms)\n")
    print("| Platoon Size | Repeats | Ed25519 Sign (ms) | Full Verify Seq (ms) | Parallel Batch Verify (ms) |")
    print("| --- | --- | --- | --- | --- |")
    for r in scaling_df.itertuples(index=False):
        print(
            f"| {int(r.platoon_size)} | {int(r.repeats)} | "
            f"{r.sign_per_msg_ms:.3f} +/- {r.sign_per_msg_ci95_ms:.3f} | "
            f"{r.seq_per_msg_ms:.3f} +/- {r.seq_per_msg_ci95_ms:.3f} | "
            f"{r.batch_per_msg_ms:.3f} +/- {r.batch_per_msg_ci95_ms:.3f} |"
        )


def generate_all_plots(results_dir: Path, *, quick: bool = False) -> list[Path]:
    """Generate all PNG (300 dpi) and PDF figures from ``results_dir`` CSVs."""
    fig_dir = results_dir / "figures"
    outputs: list[Path] = []

    summary_path = results_dir / "summary.csv"
    if summary_path.exists():
        summary_df = pd.read_csv(summary_path)
        outputs.extend(_plot_collisions_and_min_gap(summary_df, fig_dir))
        outputs.extend(_plot_spacing_rms_boxplot(summary_df, fig_dir))
        outputs.extend(_plot_detection_latency(summary_df, fig_dir))
        outputs.extend(_plot_beacon_overhead(summary_df, fig_dir))
        print_summary_and_wilcoxon(summary_df)

    scaling_path = results_dir / "verify_scaling.csv"
    if scaling_path.exists():
        scaling_df = pd.read_csv(scaling_path)
        outputs.extend(_plot_verify_scaling(scaling_df, fig_dir, quick=quick))
        print_crypto_scaling_table(scaling_df)

    net_path = results_dir / "network_profiles.csv"
    if net_path.exists():
        outputs.extend(_plot_network_profiles(pd.read_csv(net_path), fig_dir))

    sweep_path = results_dir / "intensity_sweep.csv"
    if sweep_path.exists():
        outputs.extend(_plot_intensity_sweep(pd.read_csv(sweep_path), fig_dir, quick=quick))

    per_atk_path = results_dir / "per_attack.csv"
    if per_atk_path.exists():
        outputs.extend(_plot_per_attack_comparison(pd.read_csv(per_atk_path), fig_dir, quick=quick))

    return outputs


def main() -> None:
    """CLI entry point for rendering all figures and statistical summaries."""
    parser = argparse.ArgumentParser(description="Generate experiment figures and summary stats.")
    parser.add_argument("--results-dir", default="results", help="Directory containing CSV outputs.")
    parser.add_argument("--quick", action="store_true", help="Save fast PNG figures only.")
    args = parser.parse_args()
    paths = generate_all_plots(Path(args.results_dir), quick=args.quick)
    print(f"\nGenerated {len(paths)} figure files in {Path(args.results_dir) / 'figures'}.")


if __name__ == "__main__":
    main()
