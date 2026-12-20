"""Batch experiment runner across configs, intensities, and attacks.

Runs benchmark experiments (over the 6G V2X profile) and saves tidy CSV outputs under ``results/``:
1. Paired 4-config (``none``, ``crypto``, ``crypto_ids``, ``full``) x N-seed matrix
   with resumable execution -> ``results/summary.csv``.
2. Forward-privacy epoch key theft demonstration -> ``results/forward_privacy.csv``.
3. Attack-intensity sweep (``bias_accel`` in ``[1, 2.5, 4, 6]``) across all 4
   configs x N seeds -> ``results/intensity_sweep.csv``.
4. Per-attack-type comparison (``dos``, ``deception``, ``replay``, ``insider``
   alone) across all 4 configs x N seeds -> ``results/per_attack.csv``.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace
import os
from pathlib import Path
import sys

import numpy as np
import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.beacon import Beacon  # noqa: E402
from src.config import AppConfig, load_config  # noqa: E402
from src.metrics import (  # noqa: E402
    AttackWindow,
    compute_detection_table,
)
from src.security import (  # noqa: E402
    CertificateAuthority,
    LeaderKeyManager,
    VehicleIdentity,
    forward_privacy_demo,
    seal,
    serialize_sealed_beacon,
    sign_beacon,
)
from src.simulate import apply_config_preset, run_simulation  # noqa: E402

CONFIG_PRESETS: tuple[str, ...] = ("none", "crypto", "crypto_ids", "full")
INTENSITY_LEVELS: tuple[float, ...] = (1.0, 2.5, 4.0, 6.0)
PER_ATTACK_TYPES: tuple[str, ...] = ("dos", "deception", "replay", "insider")


def _beacon_wire_sizes(cfg: AppConfig, seed: int) -> tuple[int, int]:
    """Return wire beacon byte sizes for F2F CACC and leader-bound telemetry."""
    b = Beacon(1, 1, 1.0, 100.0, 20.0, 0.0)
    unsecured_bytes = len(b.to_bytes())
    if not cfg.modes.security_on:
        return unsecured_bytes, unsecured_bytes

    rng = np.random.default_rng(seed)
    ca = CertificateAuthority(cert_validity_s=cfg.security.cert_validity_s, rng=rng)
    ident = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=cfg.security.cert_validity_s, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    sig = sign_beacon(b, ident)
    sealed_sample = seal(b, sig, ident.cert, km.public_key_bytes, 0, rng=rng)
    sealed_bytes = len(serialize_sealed_beacon(sealed_sample))
    return sealed_bytes, sealed_bytes


def _run_paired_task(args: tuple[str, str, int, str]) -> dict[str, object]:
    """Execute one ``(config_preset, seed)`` run for Experiment 1."""
    config_path, preset, seed, profile_name = args
    base = load_config(config_path)
    cfg = apply_config_preset(base, preset)
    cfg = replace(
        cfg,
        simulation=replace(cfg.simulation, seed=seed),
        network=replace(cfg.network, active_profile=profile_name),
        attacks=replace(cfg.attacks, enabled=True),
        output=replace(cfg.output, save_csv=False, save_plots=False),
    )
    res = run_simulation(cfg)
    s = res.summary
    cacc_bytes, sealed_bytes = _beacon_wire_sizes(cfg, seed)

    row: dict[str, object] = {
        "config": preset,
        "seed": seed,
        "collisions": s.collision_count,
        "worst_spacing_error": s.worst_spacing_error,
        "min_time_headway_s": s.min_time_headway_s,
        "attack_window_min_gap_m": s.attack_window_min_gap_m,
        "min_gap": s.min_inter_vehicle_gap,  # Legacy column; confounded by final standstill stop.
        "spacing_error_rms": s.rms_spacing_error,
        "time_to_stability": res.stability_recovery_s if res.stability_recovery_s is not None else float("nan"),
        "stability_status": res.stability_status,
        "bytes_per_beacon": cacc_bytes,
        "sealed_bytes_per_beacon": sealed_bytes,
        "controller_switches": res.controller_switches,
        "fallback_ratio": s.fallback_ratio,
        "fallback_duty_cycle_pct": s.fallback_duty_cycle_pct,
        "pdr": s.packet_delivery_ratio,
        "tpr": float("nan"),
        "fpr": float("nan"),
        "clean_fp_per_min": float("nan"),
        "detection_latency_s": float("nan"),
        "latency_dos_s": float("nan"),
        "latency_deception_s": float("nan"),
        "latency_replay_s": float("nan"),
        "latency_insider_s": float("nan"),
    }
    for fid, pct in sorted(s.per_follower_fallback_pct.items()):
        row[f"fallback_pct_{fid}"] = pct

    if cfg.modes.ids_on:
        from src.attacks import AttackScheduler

        sched = AttackScheduler(
            cfg.attacks, np.random.default_rng(seed), n_followers=cfg.simulation.n_followers
        )
        windows = [
            AttackWindow(e.target_vehicle_id, e.attack_type, e.start_time, e.end_time)
            for e in sched.schedule
        ]
        n_steps = int(round(cfg.simulation.sim_duration / cfg.simulation.dt)) + 1
        times = [round(k * cfg.simulation.dt, 9) for k in range(n_steps)]
        det = compute_detection_table(
            res.alerts, windows, times=times, n_vehicles=cfg.simulation.n_followers
        )
        by_type = det.set_index("attack_type")
        total_w = int(det["windows"].sum())
        row["tpr"] = float(det["detected"].sum() / total_w) if total_w > 0 else float("nan")
        row["fpr"] = float(det["fpr"].mean())
        lat_vals = det["mean_latency_s"].dropna()
        row["detection_latency_s"] = float(lat_vals.mean()) if not lat_vals.empty else float("nan")
        for atype in ("dos", "deception", "replay", "insider"):
            if atype in by_type.index:
                row[f"latency_{atype}_s"] = float(by_type.loc[atype, "mean_latency_s"])
        clean_cfg = replace(cfg, attacks=replace(cfg.attacks, enabled=False))
        clean_res = run_simulation(clean_cfg)
        row["clean_fp_per_min"] = clean_res.clean_fpr_per_min
    return row


def run_paired_matrix(
    config_path: Path,
    seeds: list[int],
    results_dir: Path,
    workers: int,
) -> pd.DataFrame:
    """Run 4-config x N-seed paired experiment with resumable CSV output."""
    out_path = results_dir / "summary.csv"
    required_cols = {"worst_spacing_error", "min_time_headway_s", "latency_insider_s"}
    existing = pd.read_csv(out_path) if out_path.exists() else pd.DataFrame()
    if not existing.empty and not required_cols.issubset(existing.columns):
        existing = pd.DataFrame()
    done = (
        {(str(r["config"]), int(r["seed"])) for r in existing.to_dict("records")}
        if not existing.empty
        else set()
    )
    tasks = [
        (str(config_path), preset, seed, "6g")
        for preset in CONFIG_PRESETS
        for seed in seeds
        if (preset, seed) not in done
    ]
    if not tasks:
        return existing

    rows = existing.to_dict("records") if not existing.empty else []
    order = {p: idx for idx, p in enumerate(CONFIG_PRESETS)}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_run_paired_task, t) for t in tasks]
        for fut in as_completed(futures):
            rows.append(fut.result())
            df_now = pd.DataFrame(rows)
            df_now["_ord"] = df_now["config"].map(order)
            df_now = df_now.sort_values(["_ord", "seed"]).drop(columns=["_ord"])
            df_now.to_csv(out_path, index=False)

    return pd.read_csv(out_path)


def _run_intensity_task(args: tuple[str, float, str, int]) -> dict[str, object]:
    """Execute one ``(bias_accel, config_preset, seed)`` run for intensity sweep."""
    config_path, bias_accel, preset, seed = args
    base = load_config(config_path)
    cfg = apply_config_preset(base, preset)
    cfg = replace(
        cfg,
        simulation=replace(cfg.simulation, seed=seed),
        attacks=replace(
            cfg.attacks,
            enabled=True,
            attack_type="hybrid",
            bias_accel=bias_accel,
            insider_bias_accel=bias_accel,
        ),
        output=replace(cfg.output, save_csv=False, save_plots=False),
    )
    res = run_simulation(cfg)
    s = res.summary
    return {
        "bias_accel": bias_accel,
        "config": preset,
        "seed": seed,
        "collisions": s.collision_count,
        "had_collision": 1 if s.collision_count > 0 else 0,
        "worst_spacing_error": s.worst_spacing_error,
        "min_time_headway_s": s.min_time_headway_s,
        "attack_window_min_gap_m": s.attack_window_min_gap_m,
        "spacing_error_rms": s.rms_spacing_error,
        "fallback_duty_cycle_pct": s.fallback_duty_cycle_pct,
        "controller_switches": res.controller_switches,
    }


def run_intensity_sweep(
    config_path: Path,
    seeds: list[int],
    results_dir: Path,
    workers: int,
    intensities: tuple[float, ...] = INTENSITY_LEVELS,
) -> pd.DataFrame:
    """Experiment 5: sweep deception/insider ``bias_accel`` across all 4 configs x N seeds."""
    out_path = results_dir / "intensity_sweep.csv"
    existing = pd.read_csv(out_path) if out_path.exists() else pd.DataFrame()
    done = (
        {(float(r["bias_accel"]), str(r["config"]), int(r["seed"])) for r in existing.to_dict("records")}
        if not existing.empty
        else set()
    )
    tasks = [
        (str(config_path), float(b), preset, seed)
        for b in intensities
        for preset in CONFIG_PRESETS
        for seed in seeds
        if (float(b), preset, seed) not in done
    ]
    if not tasks:
        return existing

    rows = existing.to_dict("records") if not existing.empty else []
    order = {p: idx for idx, p in enumerate(CONFIG_PRESETS)}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for item in pool.map(_run_intensity_task, tasks):
            rows.append(item)
    df_now = pd.DataFrame(rows)
    df_now["_ord"] = df_now["config"].map(order)
    df_now = df_now.sort_values(["bias_accel", "_ord", "seed"]).drop(columns=["_ord"])
    df_now.to_csv(out_path, index=False)
    return df_now


def _run_per_attack_task(args: tuple[str, str, str, int]) -> dict[str, object]:
    """Execute one ``(attack_type, config_preset, seed)`` run for Experiment 6."""
    config_path, atype, preset, seed = args
    base = load_config(config_path)
    cfg = apply_config_preset(base, preset)
    cfg = replace(
        cfg,
        simulation=replace(cfg.simulation, seed=seed),
        attacks=replace(cfg.attacks, enabled=True, attack_type=atype),
        output=replace(cfg.output, save_csv=False, save_plots=False),
    )
    res = run_simulation(cfg)
    s = res.summary
    tpr = float("nan")
    fpr = float("nan")
    det_lat = float("nan")
    if cfg.modes.ids_on:
        from src.attacks import AttackScheduler

        sched = AttackScheduler(
            cfg.attacks, np.random.default_rng(seed), n_followers=cfg.simulation.n_followers
        )
        windows = [
            AttackWindow(e.target_vehicle_id, e.attack_type, e.start_time, e.end_time)
            for e in sched.schedule
        ]
        n_steps = int(round(cfg.simulation.sim_duration / cfg.simulation.dt)) + 1
        times = [round(k * cfg.simulation.dt, 9) for k in range(n_steps)]
        det = compute_detection_table(
            res.alerts,
            windows,
            times=times,
            n_vehicles=cfg.simulation.n_followers,
            attack_types=(atype,),
        )
        if not det.empty:
            tpr = float(det["tpr"].iloc[0])
            fpr = float(det["fpr"].iloc[0])
            det_lat = float(det["mean_latency_s"].iloc[0])

    return {
        "attack_type": atype,
        "config": preset,
        "seed": seed,
        "collisions": s.collision_count,
        "had_collision": 1 if s.collision_count > 0 else 0,
        "worst_spacing_error": s.worst_spacing_error,
        "min_time_headway_s": s.min_time_headway_s,
        "attack_window_min_gap_m": s.attack_window_min_gap_m,
        "spacing_error_rms": s.rms_spacing_error,
        "fallback_duty_cycle_pct": s.fallback_duty_cycle_pct,
        "controller_switches": res.controller_switches,
        "tpr": tpr,
        "fpr": fpr,
        "detection_latency_s": det_lat,
    }


def run_per_attack_comparison(
    config_path: Path,
    seeds: list[int],
    results_dir: Path,
    workers: int,
    attack_types: tuple[str, ...] = PER_ATTACK_TYPES,
) -> pd.DataFrame:
    """Experiment 6: evaluate each attack type alone across all 4 configs x N seeds."""
    out_path = results_dir / "per_attack.csv"
    existing = pd.read_csv(out_path) if out_path.exists() else pd.DataFrame()
    done = (
        {(str(r["attack_type"]), str(r["config"]), int(r["seed"])) for r in existing.to_dict("records")}
        if not existing.empty
        else set()
    )
    tasks = [
        (str(config_path), atype, preset, seed)
        for atype in attack_types
        for preset in CONFIG_PRESETS
        for seed in seeds
        if (atype, preset, seed) not in done
    ]
    if not tasks:
        return existing

    rows = existing.to_dict("records") if not existing.empty else []
    atk_order = {a: idx for idx, a in enumerate(attack_types)}
    cfg_order = {p: idx for idx, p in enumerate(CONFIG_PRESETS)}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for item in pool.map(_run_per_attack_task, tasks):
            rows.append(item)
    df_now = pd.DataFrame(rows)
    df_now["_aord"] = df_now["attack_type"].map(atk_order)
    df_now["_cord"] = df_now["config"].map(cfg_order)
    df_now = df_now.sort_values(["_aord", "_cord", "seed"]).drop(columns=["_aord", "_cord"])
    df_now.to_csv(out_path, index=False)
    return df_now


def run_experiment_matrix(
    base_config: AppConfig,
    output_dir: Path,
    *,
    config_path: Path = Path("config.yaml"),
    n_seeds: int = 20,
    workers: int | None = None,
    only: str = "all",
) -> None:
    """Execute selected benchmark experiments and write CSV artifacts."""
    del base_config
    output_dir.mkdir(parents=True, exist_ok=True)
    seeds = [42 + i for i in range(n_seeds)]
    n_workers = workers or min(4, max(1, os.cpu_count() or 2))

    if only in ("all", "matrix"):
        run_paired_matrix(config_path, seeds, output_dir, n_workers)
    if only == "all":
        forward_privacy_demo(seed=42).to_csv(output_dir / "forward_privacy.csv", index=False)
    if only in ("all", "intensity"):
        run_intensity_sweep(config_path, seeds, output_dir, n_workers)
    if only in ("all", "per_attack"):
        run_per_attack_comparison(config_path, seeds, output_dir, n_workers)


def main() -> None:
    """CLI entry point for running benchmark experiments."""
    parser = argparse.ArgumentParser(description="Run secure-platoon experiment suite.")
    parser.add_argument("--config-file", default="config.yaml", help="Path to config YAML.")
    parser.add_argument("--results-dir", default="results", help="Output directory.")
    parser.add_argument("--seeds", type=int, default=20, help="Number of seeds (default 20).")
    parser.add_argument(
        "--only",
        choices=["all", "matrix", "intensity", "per_attack"],
        default="all",
        help="Run a single experiment group or all.",
    )
    parser.add_argument("--quick", action="store_true", help="Quick smoke test (2 seeds).")
    parser.add_argument("--workers", type=int, default=None, help="Worker process count.")
    args = parser.parse_args()

    n_seeds = 2 if args.quick else args.seeds
    cfg_path = Path(args.config_file)
    out_dir = Path(args.results_dir)
    run_experiment_matrix(
        load_config(cfg_path),
        out_dir,
        config_path=cfg_path,
        n_seeds=n_seeds,
        workers=args.workers,
        only=args.only,
    )
    print(f"Experiments finished ({n_seeds} seeds, mode={args.only}). CSVs saved in {out_dir}.")


if __name__ == "__main__":
    main()
