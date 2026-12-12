"""Batch experiment runner across configs, platoon sizes, and V2X profiles.

Runs four experiments and saves tidy CSV outputs under ``results/``:
1. Paired 4-config (``none``, ``crypto``, ``crypto_ids``, ``full``) x N-seed matrix
   with resumable execution -> ``results/summary.csv``.
2. Sequential vs. parallel batch verification scaling -> ``results/verify_scaling.csv``.
3. 6G vs. DSRC network profile comparison (``full`` mode) -> ``results/network_profiles.csv``.
4. Forward-privacy epoch key theft demonstration -> ``results/forward_privacy.csv``.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace
import os
from pathlib import Path
import sys
import time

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
    SecurityReceiverState,
    VehicleIdentity,
    forward_privacy_demo,
    process_beacon,
    seal,
    serialize_sealed_beacon,
    serialize_signed_beacon,
    sign_beacon,
    verify_batch,
    verify_sequential,
)
from src.simulate import apply_config_preset, run_simulation  # noqa: E402

CONFIG_PRESETS: tuple[str, ...] = ("none", "crypto", "crypto_ids", "full")


def _measure_crypto_cost(cfg: AppConfig, seed: int) -> tuple[float, int, int]:
    """Measure real per-message verify time (ms) and wire beacon byte sizes."""
    b = Beacon(1, 1, 1.0, 100.0, 20.0, 0.0)
    unsecured_bytes = len(b.to_bytes())
    if not cfg.modes.security_on:
        return 0.0, unsecured_bytes, unsecured_bytes

    rng = np.random.default_rng(seed)
    ca = CertificateAuthority(cert_validity_s=cfg.security.cert_validity_s, rng=rng)
    ident = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=cfg.security.cert_validity_s, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    sig = sign_beacon(b, ident)
    cacc_bytes = len(serialize_signed_beacon(b, sig, ident.cert))
    sealed_sample = seal(b, sig, ident.cert, km.public_key_bytes, 0, rng=rng)
    sealed_bytes = len(serialize_sealed_beacon(sealed_sample))

    state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=cfg.security.delta_T)
    trials = 10
    total_s = 0.0
    for k in range(1, trials + 1):
        bk = Beacon(1, k, float(k), 100.0 + k, 20.0, 0.0)
        sb = seal(bk, sign_beacon(bk, ident), ident.cert, km.public_key_bytes, 0, rng=rng)
        t0 = time.perf_counter()
        process_beacon(sb, float(k) + 0.01, state)
        total_s += time.perf_counter() - t0
    return (total_s / trials) * 1000.0, cacc_bytes, sealed_bytes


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
    verify_ms, cacc_bytes, sealed_bytes = _measure_crypto_cost(cfg, seed)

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
        "verify_time_per_msg_ms": verify_ms,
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
    existing = pd.read_csv(out_path) if out_path.exists() else pd.DataFrame()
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


def run_verify_scaling(results_dir: Path, sizes: tuple[int, ...] = (5, 10, 20, 30, 50)) -> pd.DataFrame:
    """Experiment 2: measure sequential vs. parallel batch verify time across platoon sizes."""
    rng = np.random.default_rng(42)
    ca = CertificateAuthority(cert_validity_s=300.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    max_n = max(sizes)
    identities = [VehicleIdentity.create(i, ca, valid_from=0.0, valid_to=300.0, rng=rng) for i in range(max_n)]

    rows: list[dict[str, object]] = []
    for n in sizes:
        sealed = []
        for i in range(n):
            b = Beacon(i, 1, 10.0, 100.0 + i * 25.0, 20.0, 0.0)
            sealed.append(seal(b, sign_beacon(b, identities[i]), identities[i].cert, km.public_key_bytes, 0, rng=rng))

        seq_times, batch_times = [], []
        for _ in range(3):
            s_res = verify_sequential(sealed, 10.01, SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15))
            b_res = verify_batch(sealed, 10.01, SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15), max_workers=4)
            seq_times.append(s_res.batch_time_s * 1000.0)
            batch_times.append(b_res.batch_time_s * 1000.0)

        seq_ms = float(np.mean(seq_times))
        batch_ms = float(np.mean(batch_times))
        rows.append(
            {
                "platoon_size": n,
                "seq_total_ms": seq_ms,
                "batch_total_ms": batch_ms,
                "seq_per_msg_ms": seq_ms / n,
                "batch_per_msg_ms": batch_ms / n,
            }
        )
    df = pd.DataFrame(rows)
    df.to_csv(results_dir / "verify_scaling.csv", index=False)
    return df


def _run_profile_task(args: tuple[str, str, int]) -> dict[str, object]:
    """Execute one ``(network_profile, seed)`` run in ``full`` mode."""
    config_path, profile_name, seed = args
    base = load_config(config_path)
    cfg = apply_config_preset(base, "full")
    cfg = replace(
        cfg,
        simulation=replace(cfg.simulation, seed=seed),
        network=replace(cfg.network, active_profile=profile_name),
        attacks=replace(cfg.attacks, enabled=True),
        output=replace(cfg.output, save_csv=False, save_plots=False),
    )
    res = run_simulation(cfg)
    s = res.summary
    return {
        "profile": profile_name,
        "seed": seed,
        "collisions": s.collision_count,
        "worst_spacing_error": s.worst_spacing_error,
        "min_time_headway_s": s.min_time_headway_s,
        "attack_window_min_gap_m": s.attack_window_min_gap_m,
        "min_gap": s.min_inter_vehicle_gap,  # Legacy column; confounded by final standstill stop.
        "spacing_error_rms": s.rms_spacing_error,
        "time_to_stability": res.stability_recovery_s if res.stability_recovery_s is not None else float("nan"),
        "stability_status": res.stability_status,
        "fallback_duty_cycle_pct": s.fallback_duty_cycle_pct,
        "pdr": s.packet_delivery_ratio,
        "controller_switches": res.controller_switches,
        "ids_alert_count": s.ids_alert_count,
    }


def run_network_profiles(
    config_path: Path,
    seeds: list[int],
    results_dir: Path,
    workers: int,
) -> pd.DataFrame:
    """Experiment 3: compare 6G vs. DSRC profiles under ``full`` defense."""
    tasks = [(str(config_path), prof, seed) for prof in ("6g", "dsrc") for seed in seeds]
    rows: list[dict[str, object]] = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(_run_profile_task, tasks):
            rows.append(res)
    df = pd.DataFrame(rows).sort_values(["profile", "seed"])
    df.to_csv(results_dir / "network_profiles.csv", index=False)
    return df


def run_experiment_matrix(
    base_config: AppConfig,
    output_dir: Path,
    *,
    config_path: Path = Path("config.yaml"),
    n_seeds: int = 20,
    workers: int | None = None,
) -> None:
    """Execute all 4 benchmark experiments and write CSV artifacts."""
    del base_config
    output_dir.mkdir(parents=True, exist_ok=True)
    seeds = [42 + i for i in range(n_seeds)]
    n_workers = workers or min(4, max(1, os.cpu_count() or 2))

    run_paired_matrix(config_path, seeds, output_dir, n_workers)
    run_verify_scaling(output_dir)
    run_network_profiles(config_path, seeds, output_dir, n_workers)
    forward_privacy_demo(seed=42).to_csv(output_dir / "forward_privacy.csv", index=False)


def main() -> None:
    """CLI entry point for running benchmark experiments."""
    parser = argparse.ArgumentParser(description="Run secure-platoon experiment suite.")
    parser.add_argument("--config-file", default="config.yaml", help="Path to config YAML.")
    parser.add_argument("--results-dir", default="results", help="Output directory.")
    parser.add_argument("--seeds", type=int, default=20, help="Number of seeds (default 20).")
    parser.add_argument("--quick", action="store_true", help="Smoke test with 3 seeds.")
    parser.add_argument("--workers", type=int, default=None, help="Worker process count.")
    args = parser.parse_args()

    n_seeds = 3 if args.quick else args.seeds
    cfg_path = Path(args.config_file)
    out_dir = Path(args.results_dir)
    run_experiment_matrix(
        load_config(cfg_path),
        out_dir,
        config_path=cfg_path,
        n_seeds=n_seeds,
        workers=args.workers,
    )
    print(f"Experiments finished ({n_seeds} seeds). CSVs saved in {out_dir}.")


if __name__ == "__main__":
    main()
