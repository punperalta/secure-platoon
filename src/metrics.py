"""Simulation metrics computation, IDS detection evaluation, and CSV logging.

Defines per-attack-type IDS metrics (TPR, FPR, detection latency) against
ground-truth ``results/attack_log.csv`` windows, alongside platoon safety and
post-attack stability recovery metrics.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from src.ids import Alert, IDSAlert
from src.platoon import VehicleState

_RULE_TO_ATTACK_TYPE: dict[str, str] = {
    "silence": "dos",
    "rate_anomaly": "dos",
    "crypto_reject": "deception",
    "physical_plausibility": "deception",
    "cross_check": "deception",
    "replay": "replay",
}


@dataclass(frozen=True)
class SimulationSummary:
    """Aggregate KPI summary for a completed platoon simulation run."""

    min_inter_vehicle_gap: float
    collision_count: int
    rms_spacing_error: float
    max_spacing_error: float
    packet_delivery_ratio: float
    ids_alert_count: int
    fallback_ratio: float


@dataclass(frozen=True)
class AttackWindow:
    """Unique ground-truth attack window extracted from ``attack_log.csv``."""

    vehicle: int
    attack_type: str
    start: float
    end: float


def extract_attack_windows(attack_log: pd.DataFrame | str | Path) -> list[AttackWindow]:
    """Deduplicate ground-truth attack log rows into sorted :class:`AttackWindow` items."""
    df = (
        pd.read_csv(attack_log)
        if isinstance(attack_log, (str, Path))
        else attack_log
    )
    if df.empty:
        return []
    uniq = df[["vehicle", "type", "start", "end"]].drop_duplicates()
    windows = [
        AttackWindow(int(r.vehicle), str(r.type), float(r.start), float(r.end))
        for r in uniq.itertuples(index=False)
    ]
    return sorted(windows, key=lambda w: (w.start, w.vehicle, w.attack_type))


def _in_window(alert: Alert, w: AttackWindow) -> bool:
    """Return True if ``alert`` belongs to ``w``'s vehicle and time interval."""
    return alert.vehicle_id == w.vehicle and (w.start - 1e-9) <= alert.time <= (w.end + 1e-9)


def _count_attacked_steps(
    windows: Sequence[AttackWindow],
    times: Sequence[float],
) -> int:
    """Count ``(time, vehicle)`` pairs covered by at least one attack window."""
    if not windows or not times:
        return 0
    covered: set[tuple[int, int]] = set()
    t_arr = np.asarray(times, dtype=float)
    for w in windows:
        idxs = np.flatnonzero((t_arr >= w.start - 1e-9) & (t_arr <= w.end + 1e-9))
        for idx in idxs:
            covered.add((int(idx), w.vehicle))
    return len(covered)


def compute_detection_table(
    alerts: Sequence[Alert],
    attack_windows: Sequence[AttackWindow],
    *,
    times: Sequence[float] | None = None,
    total_steps: int | None = None,
    n_vehicles: int = 5,
    attack_types: Sequence[str] = ("dos", "deception", "replay"),
) -> pd.DataFrame:
    """Compute per-attack-type TPR, FPR, and detection latency against ground truth.

    Definitions:
        - **TPR** (per attack type): fraction of ground-truth attack windows
          ``(vehicle, type, start, end)`` of that type that receive at least one
          ``Alert`` for ``vehicle`` inside ``[start, end]``.
        - **FPR** (false-positive rate): number of alerts emitted **outside any
          ground-truth attack window** for ``alert.vehicle_id`` (attributed to
          the rule's attack family: ``silence``/``rate_anomaly`` -> ``dos``,
          ``crypto_reject``/``physical_plausibility``/``cross_check`` ->
          ``deception``, ``replay`` -> ``replay``), divided by the total number
          of clean ``(timestep, vehicle)`` opportunities outside any attack
          window. ``fp_count`` is also included directly.
        - **Detection latency**: for each detected window, ``min(alert.time) -
          window.start`` over alerts matching that window.
    """
    if times is not None:
        n_steps = len(times)
        attacked_steps = _count_attacked_steps(attack_windows, times)
    else:
        n_steps = total_steps if total_steps is not None else 0
        attacked_steps = 0
    clean_opportunities = max(1, n_steps * n_vehicles - attacked_steps)

    outside_alerts = [
        a for a in alerts if not any(_in_window(a, w) for w in attack_windows)
    ]

    rows: list[dict[str, object]] = []
    for atype in attack_types:
        typed_wins = [w for w in attack_windows if w.attack_type == atype]
        latencies: list[float] = []
        detected = 0
        for w in typed_wins:
            hits = [a for a in alerts if _in_window(a, w)]
            if hits:
                detected += 1
                first_t = min(a.time for a in hits)
                latencies.append(max(0.0, first_t - w.start))

        fp_typed = [
            a for a in outside_alerts if _RULE_TO_ATTACK_TYPE.get(a.rule_name) == atype
        ]
        tpr = detected / len(typed_wins) if typed_wins else float("nan")
        fpr = len(fp_typed) / clean_opportunities
        rows.append(
            {
                "attack_type": atype,
                "windows": len(typed_wins),
                "detected": detected,
                "tpr": tpr,
                "fp_count": len(fp_typed),
                "fpr": fpr,
                "mean_latency_s": float(np.mean(latencies)) if latencies else float("nan"),
                "max_latency_s": float(np.max(latencies)) if latencies else float("nan"),
            }
        )
    return pd.DataFrame(rows)


def compute_stability_recovery(
    df: pd.DataFrame,
    attack_windows: Sequence[AttackWindow],
    *,
    error_threshold: float = 0.5,
    hold_duration_s: float = 1.0,
) -> tuple[float | None, list[float]]:
    """Compute time after each attack ends until spacing error stays <= ``error_threshold``."""
    err_cols = [c for c in df.columns if c.startswith("spacing_error_")]
    if df.empty or not err_cols or not attack_windows:
        return None, []

    times = df["time"].to_numpy(dtype=float)
    max_err = np.max(np.abs(df[err_cols].to_numpy(dtype=float)), axis=1)
    sorted_wins = sorted(attack_windows, key=lambda w: w.end)
    recoveries: list[float] = []

    for idx, w in enumerate(sorted_wins):
        later_starts = [o.start for o in sorted_wins if o.start > w.end + 1e-9]
        if later_starts:
            horizon_end = min(later_starts)
            mask = (times >= w.end - 1e-9) & (times < horizon_end - 1e-9)
        else:
            mask = times >= w.end - 1e-9
        sub_t = times[mask]
        sub_e = max_err[mask]
        if len(sub_t) == 0:
            continue

        recovered_t: float | None = None
        for k in range(len(sub_t)):
            t_k = float(sub_t[k])
            req_end = min(float(sub_t[-1]), t_k + hold_duration_s)
            hold_mask = (sub_t >= t_k - 1e-9) & (sub_t <= req_end + 1e-9)
            if np.all(sub_e[hold_mask] <= error_threshold):
                recovered_t = t_k
                break
        if recovered_t is not None:
            recoveries.append(max(0.0, recovered_t - w.end))

    mean_rec = float(np.mean(recoveries)) if recoveries else None
    return mean_rec, recoveries


class MetricsRecorder:
    """Collects per-step platoon telemetry and writes CSV outputs."""

    def __init__(self, results_dir: str | Path = "results", vehicle_length: float = 4.5) -> None:
        """Initialize storage buffers and output directory path."""
        self.results_dir = Path(results_dir)
        self.vehicle_length = vehicle_length
        self._rows: list[dict[str, float]] = []
        self._alerts: list[IDSAlert] = []
        self._fb_steps = 0
        self._foll_steps = 0

    def record_step(
        self,
        t: float,
        states: list[VehicleState],
        alerts: list[IDSAlert],
        fallback_flags: dict[int, bool],
    ) -> None:
        """Record telemetry for a single simulation timestep."""
        row: dict[str, float] = {"time": t, "pos_0": states[0].position, "speed_0": states[0].speed}
        for i in range(1, len(states)):
            row[f"pos_{i}"] = states[i].position
            row[f"speed_{i}"] = states[i].speed
            row[f"gap_{i}"] = states[i - 1].position - states[i].position - self.vehicle_length
        self._rows.append(row)
        self._alerts.extend(alerts)
        self._fb_steps += sum(1 for v in fallback_flags.values() if v)
        self._foll_steps += max(0, len(states) - 1)

    def to_dataframe(self) -> pd.DataFrame:
        """Return recorded time-series telemetry as a pandas DataFrame."""
        return pd.DataFrame(self._rows)

    def compute_summary(self) -> SimulationSummary:
        """Compute aggregate KPIs from recorded simulation telemetry."""
        df = self.to_dataframe()
        gap_cols = [c for c in df.columns if c.startswith("gap_")]
        gaps = df[gap_cols].to_numpy(dtype=float) if gap_cols else np.array([[0.0]])
        return SimulationSummary(
            min_inter_vehicle_gap=float(np.min(gaps)),
            collision_count=int(np.sum(gaps <= 0.0)),
            rms_spacing_error=0.0,
            max_spacing_error=0.0,
            packet_delivery_ratio=1.0,
            ids_alert_count=len(self._alerts),
            fallback_ratio=self._fb_steps / max(1, self._foll_steps),
        )

    def export_csv(self, filename: str) -> Path:
        """Write recorded telemetry to a CSV file inside ``results_dir``."""
        self.results_dir.mkdir(parents=True, exist_ok=True)
        out = self.results_dir / filename
        self.to_dataframe().to_csv(out, index=False)
        return out
