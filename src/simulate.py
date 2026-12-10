"""Minimal baseline simulation loop wiring platoon and V2X network."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

from src.beacon import Beacon
from src.config import AppConfig, load_config
from src.metrics import SimulationSummary
from src.network import V2XChannel
from src.platoon import Platoon, VehicleState

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


@dataclass(frozen=True)
class SimulationResult:
    """Container holding the summary KPIs and output paths of a simulation run."""

    summary: SimulationSummary
    csv_path: str | None


def create_rng(seed: int) -> np.random.Generator:
    """Create the single deterministic NumPy Generator for the simulation."""
    return np.random.default_rng(seed)


def _record_row(
    t: float,
    states: list[VehicleState],
    cfg: AppConfig,
) -> tuple[dict[str, float], list[float], list[float]]:
    """Build one telemetry row and return per-follower gaps and spacing errors."""
    row: dict[str, float] = {"time": t, "pos_0": states[0].position, "speed_0": states[0].speed}
    gaps: list[float] = []
    errors: list[float] = []
    for i in range(1, len(states)):
        gap = states[i - 1].position - states[i].position - cfg.platoon.vehicle_length
        desired = cfg.platoon.desired_gap + cfg.platoon.time_headway * states[i].speed
        err = gap - desired
        row[f"pos_{i}"] = states[i].position
        row[f"speed_{i}"] = states[i].speed
        row[f"gap_{i}"] = gap
        row[f"spacing_error_{i}"] = err
        gaps.append(gap)
        errors.append(err)
    return row, gaps, errors


def _save_plots(df: pd.DataFrame, n_followers: int, out_dir: Path) -> None:
    """Render speed-vs-time and gap-vs-time PNG plots to ``out_dir``."""
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i in range(n_followers + 1):
        label = "Leader (0)" if i == 0 else f"Follower {i}"
        ax.plot(df["time"], df[f"speed_{i}"], label=label)
    ax.set(xlabel="Time (s)", ylabel="Speed (m/s)", title="Vehicle Speed vs Time")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "speed_vs_time.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i in range(1, n_followers + 1):
        ax.plot(df["time"], df[f"gap_{i}"], label=f"Gap {i - 1}->{i}")
    ax.set(xlabel="Time (s)", ylabel="Inter-vehicle Gap (m)", title="Gap vs Time")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "gap_vs_time.png", dpi=150)
    plt.close(fig)


def run_simulation(config: AppConfig) -> SimulationResult:
    """Execute a clean baseline platoon simulation with no attacks or security."""
    rng = create_rng(config.simulation.seed)
    profile = config.network.profiles[config.network.active_profile]
    channel = V2XChannel(profile, rng)
    platoon = Platoon(config.simulation.n_followers, config.platoon)
    dt = config.simulation.dt
    n_steps = int(round(config.simulation.sim_duration / dt))
    beacon_steps = max(1, int(round(config.simulation.beacon_period / dt)))
    latest: dict[int, Beacon | None] = {i: None for i in range(1, config.simulation.n_followers + 1)}
    rows, all_gaps, all_errors = [], [], []
    seq = 0

    for step_idx in range(n_steps + 1):
        t = round(step_idx * dt, 9)
        if step_idx % beacon_steps == 0:
            for sid in range(config.simulation.n_followers):
                st = platoon.vehicles[sid].state
                b = Beacon(sid, seq, t, st.position, st.speed, st.accel)
                channel.send(sid, sid + 1, t, b.to_bytes())
            seq += 1
        for pkt in channel.receive(t):
            b = Beacon.from_bytes(pkt.payload)
            prev = latest.get(pkt.receiver_id)
            if prev is None or b.seq >= prev.seq:
                latest[pkt.receiver_id] = b
        states = platoon.step(t, dt, latest, {})
        row, gaps, errors = _record_row(t, states, config)
        rows.append(row)
        all_gaps.extend(gaps)
        all_errors.extend(errors)

    df = pd.DataFrame(rows)
    out_dir = Path(config.output.results_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path: Path | None = None
    if config.output.save_csv:
        csv_path = out_dir / "baseline.csv"
        df.to_csv(csv_path, index=False)
    if config.output.save_plots:
        _save_plots(df, config.simulation.n_followers, out_dir)

    err_arr = np.asarray(all_errors, dtype=float)
    pdr = channel.delivered_count / channel.sent_count if channel.sent_count else 1.0
    summary = SimulationSummary(
        min_inter_vehicle_gap=float(min(all_gaps)),
        collision_count=len(platoon.collisions),
        rms_spacing_error=float(np.sqrt(np.mean(err_arr**2))),
        max_spacing_error=float(np.max(np.abs(err_arr))),
        packet_delivery_ratio=pdr,
        ids_alert_count=0,
        fallback_ratio=0.0,
    )
    return SimulationResult(summary=summary, csv_path=str(csv_path) if csv_path else None)


def main() -> None:
    """CLI entry point for running a single configured baseline simulation."""
    result = run_simulation(load_config("config.yaml"))
    s = result.summary
    print(f"Min gap: {s.min_inter_vehicle_gap:.3f} m | Spacing-error RMS: {s.rms_spacing_error:.4f} m")


if __name__ == "__main__":
    main()
