"""Streamlit interactive dashboard for exploring ``secure-platoon`` simulations.

Reads simulation CSV artifacts from ``results/``, provides a sidebar to launch
new runs via ``python -m src.simulate``, and renders six diagnostic panels in a
wide, screenshot-friendly layout.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile

import matplotlib
import numpy as np
import pandas as pd
import streamlit as st
import yaml

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import ListedColormap  # noqa: E402

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.beacon import Beacon  # noqa: E402
from src.metrics import compute_safety_metrics, extract_attack_windows  # noqa: E402
from src.security import (  # noqa: E402
    CertificateAuthority,
    LeaderKeyManager,
    SecurityReceiverState,
    VehicleIdentity,
    seal,
    sign_beacon,
    verify_batch,
    verify_sequential,
)

RESULTS_DIR = _REPO_ROOT / "results"
CONFIG_PATH = _REPO_ROOT / "config.yaml"

PALETTE = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd", "#8c564b"]
ATTACK_COLORS = {
    "dos": "#d62728",
    "deception": "#ff7f0e",
    "replay": "#9467bd",
    "insider": "#e377c2",
    "stolen_credential": "#8c564b",
}


def _expected_csv_name(preset: str, attacks_on: bool) -> str:
    """Map UI preset and attack toggle to the telemetry CSV filename."""
    sec_tag = "secured_" if preset in ("crypto", "crypto_ids", "full") else ""
    atk_tag = "attacked" if attacks_on else "baseline"
    return f"{sec_tag}{atk_tag}.csv"


def _run_sim_subprocess(
    preset: str,
    network_profile: str,
    seed: int,
    attacks_on: bool,
    attack_type: str = "hybrid",
) -> tuple[bool, str]:
    """Run ``src.simulate`` in a subprocess with a temp YAML setting network profile."""
    raw = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    raw["network"]["active_profile"] = network_profile
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
        yaml.safe_dump(raw, tmp, sort_keys=False)
        tmp_path = Path(tmp.name)
    try:
        cmd = [
            sys.executable,
            "-m",
            "src.simulate",
            "--config-file",
            str(tmp_path),
            "--config",
            preset,
            "--attacks",
            "on" if attacks_on else "off",
            "--attack-type",
            attack_type,
            "--seed",
            str(seed),
        ]
        proc = subprocess.run(cmd, cwd=_REPO_ROOT, capture_output=True, text=True, check=False)
        output = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode == 0, output.strip()
    finally:
        tmp_path.unlink(missing_ok=True)


def _load_csv(path: Path) -> pd.DataFrame | None:
    """Load a CSV file if present and non-empty."""
    if not path.exists():
        return None
    try:
        return pd.read_csv(path)
    except pd.errors.EmptyDataError:
        return pd.DataFrame()


def _load_telemetry_csv(preset: str, attacks_on: bool) -> tuple[pd.DataFrame | None, str]:
    """Load matching telemetry CSV or fall back to any available telemetry CSV."""
    preferred = RESULTS_DIR / _expected_csv_name(preset, attacks_on)
    if preferred.exists():
        return _load_csv(preferred), preferred.name
    for name in ("secured_attacked.csv", "attacked.csv", "secured_baseline.csv", "baseline.csv"):
        cand = RESULTS_DIR / name
        if cand.exists():
            return _load_csv(cand), cand.name
    return None, ""


def _shade_attack_windows(ax: plt.Axes, attack_df: pd.DataFrame | None) -> None:
    """Shade ground-truth attack intervals on a time-series matplotlib axes."""
    if attack_df is None or attack_df.empty:
        return
    windows = attack_df[["type", "start", "end"]].drop_duplicates()
    seen: set[str] = set()
    for row in windows.itertuples(index=False):
        atype = str(row.type)
        lbl = f"Attack: {atype}" if atype not in seen else None
        seen.add(atype)
        ax.axvspan(
            float(row.start),
            float(row.end),
            color=ATTACK_COLORS.get(atype, "#7f7f7f"),
            alpha=0.14,
            label=lbl,
        )


def _compute_fallback_pct_from_trust(
    trust_df: pd.DataFrame | None,
    telem_df: pd.DataFrame | None,
) -> tuple[float, dict[int, float]]:
    """Estimate overall and per-follower ACC fallback duty cycle (%) from ``trust_log.csv``."""
    if telem_df is None or telem_df.empty:
        return 0.0, {}
    gap_cols = sorted(c for c in telem_df.columns if c.startswith("gap_"))
    n_followers = len(gap_cols)
    if n_followers == 0:
        return 0.0, {}
    t_start = float(telem_df["time"].iloc[0])
    t_end = float(telem_df["time"].iloc[-1])
    total_dur = max(1e-9, t_end - t_start)

    per_foll: dict[int, float] = {fid: 0.0 for fid in range(1, n_followers + 1)}
    if trust_df is None or trust_df.empty:
        return 0.0, per_foll

    sw = trust_df[trust_df["event_type"] == "controller_switch"]
    if sw.empty:
        return 0.0, per_foll

    for fid in range(1, n_followers + 1):
        sub = sw[sw["vehicle_id"] == fid].sort_values("time")
        in_acc = False
        acc_start = t_start
        acc_time = 0.0
        for row in sub.itertuples(index=False):
            t_ev = float(row.time)
            after = str(row.controller_after).lower()
            if after == "acc" and not in_acc:
                in_acc = True
                acc_start = t_ev
            elif after == "cacc" and in_acc:
                acc_time += max(0.0, t_ev - acc_start)
                in_acc = False
        if in_acc:
            acc_time += max(0.0, t_end - acc_start)
        per_foll[fid] = 100.0 * acc_time / total_dur

    overall = sum(per_foll.values()) / n_followers
    return overall, per_foll


def _render_metric_cards(
    telem_df: pd.DataFrame | None,
    det_df: pd.DataFrame | None,
    attack_df: pd.DataFrame | None,
    trust_df: pd.DataFrame | None,
) -> None:
    """Panel 4: Render rounded safety, fallback, and detection KPI metric cards."""
    st.subheader("4. Platoon Safety, Fallback & IDS Metrics")
    r1 = st.columns(4)
    r2 = st.columns(4)

    if telem_df is not None and not telem_df.empty:
        windows = extract_attack_windows(attack_df) if attack_df is not None else []
        safety = compute_safety_metrics(telem_df, windows)
        err_cols = [c for c in telem_df.columns if c.startswith("spacing_error_")]
        errs = telem_df[err_cols].to_numpy(dtype=float) if err_cols else np.array([[0.0]])
        rms_err = float(np.sqrt(np.mean(errs**2)))
        fb_pct, per_foll_fb = _compute_fallback_pct_from_trust(trust_df, telem_df)
    else:
        safety = None
        rms_err = float("nan")
        fb_pct, per_foll_fb = float("nan"), {}

    r1[0].metric("Collisions", f"{safety.collisions}" if safety else "0")
    r1[1].metric(
        "Worst Spacing Error",
        f"{safety.worst_spacing_error:.2f} m" if safety and np.isfinite(safety.worst_spacing_error) else "N/A",
    )
    r1[2].metric(
        "Min Time Headway",
        f"{safety.min_time_headway_s:.2f} s" if safety and np.isfinite(safety.min_time_headway_s) else "N/A",
    )
    r1[3].metric(
        "Attack Min Gap",
        f"{safety.attack_window_min_gap_m:.2f} m" if safety and np.isfinite(safety.attack_window_min_gap_m) else "N/A",
    )

    r2[0].metric("Spacing RMS", f"{rms_err:.2f} m" if np.isfinite(rms_err) else "N/A")
    r2[1].metric("ACC Duty Cycle", f"{fb_pct:.1f} %" if np.isfinite(fb_pct) else "N/A")

    fp_summary = ""
    if det_df is not None and not det_df.empty and det_df["windows"].sum() > 0:
        tpr = float(det_df["detected"].sum() / det_df["windows"].sum())
        fpr = float(det_df["fpr"].mean())
        fp_min = float(det_df["fp_per_min"].sum()) if "fp_per_min" in det_df.columns else float("nan")
        lat_vals = det_df["mean_latency_s"].dropna()
        lat = float(lat_vals.mean()) if not lat_vals.empty else float("nan")
        r2[2].metric("Detection TPR", f"{tpr:.1%}")
        r2[3].metric("Mean Latency", f"{lat * 1000:.1f} ms" if np.isfinite(lat) else "N/A")
        fp_min_str = f" | Outside-window FP rate: {fp_min:.2f} /min" if np.isfinite(fp_min) else ""
        fp_summary = f"Mean FPR: {fpr:.4f}{fp_min_str}"
    else:
        r2[2].metric("Detection TPR", "N/A")
        r2[3].metric("Mean Latency", "N/A")

    notes: list[str] = []
    if safety and np.isfinite(safety.min_gap_confounded_m):
        notes.append(f"Legacy overall min_gap={safety.min_gap_confounded_m:.2f} m (confounded by final stop)")
    if per_foll_fb:
        foll_str = ", ".join(f"F{fid}: {pct:.1f}%" for fid, pct in sorted(per_foll_fb.items()))
        notes.append(f"Per-follower ACC duty: {foll_str}")
    if fp_summary:
        notes.append(fp_summary)
    if notes:
        st.caption(" | ".join(notes))


def _render_speed_and_gap(
    telem_df: pd.DataFrame | None,
    attack_df: pd.DataFrame | None,
    csv_name: str,
) -> None:
    """Panel 1: Plot per-vehicle speed and gap trajectories with shaded attacks."""
    st.subheader("1. Speed & Inter-Vehicle Gap (Attack Windows Shaded)")
    if telem_df is None or telem_df.empty:
        st.info("No telemetry CSV found in `results/`. Click **Run simulation** to generate one.")
        return

    st.caption(f"Showing telemetry from `results/{csv_name}`.")
    speed_cols = sorted([c for c in telem_df.columns if c.startswith("speed_")])
    gap_cols = sorted([c for c in telem_df.columns if c.startswith("gap_")])

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10, 6.2), sharex=True)
    for idx, col in enumerate(speed_cols):
        vid = col.split("_")[1]
        lbl = "Leader (0)" if vid == "0" else f"Follower {vid}"
        ax1.plot(telem_df["time"], telem_df[col], color=PALETTE[idx % len(PALETTE)], label=lbl)
    _shade_attack_windows(ax1, attack_df)
    ax1.set_ylabel("Speed (m/s)")
    ax1.set_title("Vehicle Speeds")
    ax1.grid(True, alpha=0.3)
    ax1.legend(loc="upper right", ncol=3, fontsize=8)

    for idx, col in enumerate(gap_cols):
        vid = int(col.split("_")[1])
        ax2.plot(
            telem_df["time"],
            telem_df[col],
            color=PALETTE[vid % len(PALETTE)],
            label=f"Gap {vid - 1}->{vid}",
        )
    _shade_attack_windows(ax2, attack_df)
    ax2.set_xlabel("Time (s)")
    ax2.set_ylabel("Gap (m)")
    ax2.set_title("Inter-Vehicle Gaps")
    ax2.grid(True, alpha=0.3)
    ax2.legend(loc="upper right", ncol=3, fontsize=8)

    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)


def _render_attack_vs_alert_timeline(
    attack_df: pd.DataFrame | None,
    trust_df: pd.DataFrame | None,
    sec_df: pd.DataFrame | None,
) -> None:
    """Panel 2: Plot ground-truth attack bars vs. alert/detection markers."""
    st.subheader("2. Attack vs. Alert Timeline")
    alerts_csv = _load_csv(RESULTS_DIR / "alerts_log.csv")

    fig, ax = plt.subplots(figsize=(10, 3.2))
    has_data = False
    if attack_df is not None and not attack_df.empty:
        has_data = True
        wins = attack_df[["vehicle", "type", "start", "end"]].drop_duplicates()
        seen: set[str] = set()
        for r in wins.itertuples(index=False):
            atype = str(r.type)
            lbl = f"GT {atype}" if atype not in seen else None
            seen.add(atype)
            ax.barh(
                y=1,
                width=max(0.1, float(r.end) - float(r.start)),
                left=float(r.start),
                height=0.38,
                color=ATTACK_COLORS.get(atype, "#7f7f7f"),
                alpha=0.8,
                label=lbl,
            )

    if alerts_csv is not None and not alerts_csv.empty:
        has_data = True
        rule_colors = {
            "crypto_reject": "#d62728",
            "replay": "#9467bd",
            "physical_plausibility": "#ff7f0e",
            "cross_check": "#8c564b",
            "silence": "#1f77b4",
            "rate_anomaly": "#17becf",
        }
        for rule_name, grp in alerts_csv.groupby("rule_name"):
            ax.scatter(
                grp["time"],
                np.zeros(len(grp)),
                color=rule_colors.get(str(rule_name), "#1f77b4"),
                marker="|",
                s=140,
                label=f"IDS: {rule_name}",
            )
    elif alerts_csv is None:
        if trust_df is not None and not trust_df.empty:
            tc = trust_df[trust_df["event_type"] == "trust_change"]
            if not tc.empty:
                has_data = True
                ax.scatter(tc["time"], np.zeros(len(tc)), color="#1f77b4", marker="^", s=45, label="Trust Transitions")
        if sec_df is not None and not sec_df.empty:
            rej = sec_df[sec_df["accepted"] == False]  # noqa: E712
            if not rej.empty:
                has_data = True
                ax.scatter(rej["time"], np.full(len(rej), -0.18), color="#d62728", marker="|", s=90, alpha=0.6, label="Crypto/Replay Rejects")

    if not has_data:
        plt.close(fig)
        st.info("No attack or alert events logged yet.")
        return

    ax.set_yticks([0, 1])
    ax.set_yticklabels(["IDS Alerts", "Ground-Truth Attacks"])
    ax.set_ylim(-0.5, 1.5)
    ax.set_xlabel("Time (s)")
    ax.grid(True, axis="x", alpha=0.3)
    ax.legend(loc="upper right", ncol=4, fontsize=8)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
    if alerts_csv is not None and alerts_csv.empty:
        st.caption("Zero IDS alerts logged in `results/alerts_log.csv`.")
    elif alerts_csv is None:
        st.caption(
            "Fallback view (`results/alerts_log.csv` missing): showing trust transitions and crypto rejects."
        )


def _render_trust_heatmap(
    trust_df: pd.DataFrame | None,
    telem_df: pd.DataFrame | None,
) -> None:
    """Panel 3: Plot per-predecessor trust state (TRUSTED/SUSPECT/UNTRUSTED) over time."""
    st.subheader("3. Predecessor Trust Status Over Time")
    if trust_df is None or telem_df is None or telem_df.empty:
        st.info("Run a simulation with `ids` enabled to inspect trust trajectories.")
        return

    times = telem_df["time"].to_numpy(dtype=float)
    n_grid = min(len(times), 400)
    grid_t = np.linspace(float(times[0]), float(times[-1]), n_grid)
    n_vehicles = max(1, len([c for c in telem_df.columns if c.startswith("gap_")]))
    state_map = {"TRUSTED": 0, "SUSPECT": 1, "UNTRUSTED": 2}
    mat = np.zeros((n_vehicles, n_grid), dtype=int)

    tc = trust_df[trust_df["event_type"] == "trust_change"] if not trust_df.empty else pd.DataFrame()
    for vid in range(n_vehicles):
        v_events = tc[tc["vehicle_id"] == vid].sort_values("time") if not tc.empty else pd.DataFrame()
        cur = 0
        ev_idx = 0
        ev_rows = list(v_events.itertuples(index=False))
        for j, t_val in enumerate(grid_t):
            while ev_idx < len(ev_rows) and float(ev_rows[ev_idx].time) <= t_val + 1e-9:
                cur = state_map.get(str(ev_rows[ev_idx].to_state), cur)
                ev_idx += 1
            mat[vid, j] = cur

    fig, ax = plt.subplots(figsize=(10, 2.8))
    cmap = ListedColormap(["#2ca02c", "#ff7f0e", "#d62728"])
    im = ax.imshow(
        mat,
        aspect="auto",
        cmap=cmap,
        vmin=0,
        vmax=2,
        extent=[float(grid_t[0]), float(grid_t[-1]), n_vehicles - 0.5, -0.5],
        interpolation="nearest",
    )
    ax.set_yticks(range(n_vehicles))
    ax.set_yticklabels(["Pred 0 (Leader)" if i == 0 else f"Pred {i} (Follower {i})" for i in range(n_vehicles)])
    ax.set_ylabel("Monitored Predecessor")
    ax.set_xlabel("Time (s)")
    cbar = fig.colorbar(im, ax=ax, ticks=[0, 1, 2])
    cbar.ax.set_yticklabels(["TRUSTED", "SUSPECT", "UNTRUSTED"])
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)


@st.cache_data(show_spinner=False)
def _measure_crypto_overhead(batch_size: int = 25) -> dict[str, float]:
    """Measure real Ed25519 sign/verify and sequential vs. batch timings."""
    rng = np.random.default_rng(42)
    ca = CertificateAuthority(cert_validity_s=300.0, rng=rng)
    identities = [VehicleIdentity.create(i, ca, valid_from=0.0, valid_to=300.0, rng=rng) for i in range(batch_size)]
    km = LeaderKeyManager(rng=rng, initial_epoch=0)

    import time

    beacons = [Beacon(i, 1, 10.0, 100.0 + i * 20.0, 20.0, 0.0) for i in range(batch_size)]
    t0 = time.perf_counter()
    sigs = [sign_beacon(b, ident) for b, ident in zip(beacons, identities)]
    sign_ms = ((time.perf_counter() - t0) / batch_size) * 1000.0

    sealed = [
        seal(b, sig, ident.cert, km.public_key_bytes, 0, rng=rng)
        for b, sig, ident in zip(beacons, sigs, identities)
    ]
    seq_res = verify_sequential(sealed, 10.02, SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15))
    par_res = verify_batch(sealed, 10.02, SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15), max_workers=4)
    return {
        "sign_ms": sign_ms,
        "seq_total_ms": seq_res.batch_time_s * 1000.0,
        "batch_total_ms": par_res.batch_time_s * 1000.0,
        "seq_per_msg_ms": seq_res.mean_per_msg_s * 1000.0,
        "batch_per_msg_ms": par_res.mean_per_msg_s * 1000.0,
    }


def _render_crypto_overhead() -> None:
    """Panel 5: Display real sign/verify and sequential vs. batch verification overhead."""
    st.subheader("5. Crypto Overhead (Sign/Verify & Sequential vs. Batch)")
    timings = _measure_crypto_overhead(25)
    labels = ["Ed25519 Sign\n(per msg)", "Sequential Verify\n(per msg)", "Parallel Batch Verify\n(per msg)"]
    vals = [timings["sign_ms"], timings["seq_per_msg_ms"], timings["batch_per_msg_ms"]]

    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    bars = ax.bar(labels, vals, color=[PALETTE[0], PALETTE[1], PALETTE[2]])
    ax.bar_label(bars, fmt="%.2f ms", padding=3, fontsize=8)
    ax.set_ylabel("Latency (ms)")
    ax.set_title(
        f"25-Msg Batch: Seq={timings['seq_total_ms']:.1f} ms vs Batch={timings['batch_total_ms']:.1f} ms"
    )
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
    st.caption(
        "Measured live via `src.security` (`cryptography` has no algebraic Ed25519 batch verify; "
        "`src/simulate.py` does not export per-run crypto timings to `results/`)."
    )


def _render_reject_reasons(sec_df: pd.DataFrame | None) -> None:
    """Panel 6: Bar chart of security rejection counts by reason."""
    st.subheader("6. Security Reject Reasons")
    if sec_df is None or sec_df.empty:
        st.info("No `results/security_log.csv` entries available.")
        return

    rej = sec_df[sec_df["accepted"] == False]  # noqa: E712
    if rej.empty:
        st.info("Zero rejected packets in `results/security_log.csv`.")
        return

    counts = rej["reject_reason"].value_counts()
    fig, ax = plt.subplots(figsize=(5.5, 3.2))
    bars = ax.bar(counts.index.astype(str), counts.values, color=PALETTE[3])
    ax.bar_label(bars, padding=3, fontsize=8)
    ax.set_ylabel("Rejected Packets")
    ax.set_title("Rejections by Reason")
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)


def render_dashboard() -> None:
    """Render the Streamlit user interface for platoon simulation analysis."""
    st.set_page_config(page_title="Secure Platoon Dashboard", layout="wide")
    st.title("Secure Platoon — V2X Cyber-Resilience Dashboard")

    with st.sidebar:
        st.header("Simulation Controls")
        preset = st.selectbox("Config Preset", ["full", "crypto_ids", "crypto", "none"], index=0)
        network_profile = st.selectbox("Network Profile", ["6g", "dsrc"], index=0)
        seed = int(st.number_input("RNG Seed", min_value=0, max_value=999999, value=42, step=1))
        attacks_on = st.toggle("Attacks Enabled", value=True)
        attack_type = st.selectbox(
            "Attack Type",
            ["hybrid", "insider", "stolen_credential", "dos", "deception", "replay"],
            index=0,
        )

        if st.button("Run simulation", type="primary", use_container_width=True):
            with st.spinner("Running simulation..."):
                ok, log_out = _run_sim_subprocess(preset, network_profile, seed, attacks_on, attack_type)
            if ok:
                st.success("Simulation completed.")
            else:
                st.error("Simulation failed.")
            if log_out:
                st.code(log_out, language="text")

    telem_df, csv_name = _load_telemetry_csv(preset, attacks_on)
    attack_df = _load_csv(RESULTS_DIR / "attack_log.csv")
    sec_df = _load_csv(RESULTS_DIR / "security_log.csv")
    trust_df = _load_csv(RESULTS_DIR / "trust_log.csv")
    det_df = _load_csv(RESULTS_DIR / "detection_table.csv")

    _render_metric_cards(telem_df, det_df, attack_df, trust_df)
    st.divider()
    _render_speed_and_gap(telem_df, attack_df, csv_name)
    _render_attack_vs_alert_timeline(attack_df, trust_df, sec_df)
    _render_trust_heatmap(trust_df, telem_df)

    col_left, col_right = st.columns(2)
    with col_left:
        _render_crypto_overhead()
    with col_right:
        _render_reject_reasons(sec_df)


if __name__ == "__main__":
    render_dashboard()
