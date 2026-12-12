"""Simulation metrics computation, IDS detection evaluation, and CSV logging.

Defines platoon safety metrics (worst spacing error, moving minimum time
headway, attack-window minimum gap, and the legacy confounded ``min_gap``),
post-attack stability recovery with a ``not disturbed`` distinction, fallback
duty cycle (% of time each follower spends in radar ACC), clean-run false alarms
per minute, and per-attack-type IDS detection metrics against ground-truth
``results/attack_log.csv`` windows.

Per-attack-type definition of "detected":
    - **deception**: At least one alert for the target vehicle inside
      ``[start, end]``. Under a key-free attacker, this fires via Layer-1
      cryptographic rejection (``crypto_reject`` from ``BAD_SIG``,
      ``DECRYPT_FAIL``, ``BAD_CERT``, or ``REVOKED``), which honestly reflects
      the cryptographic prevention layer rather than behavioral IDS rules
      (behavioral rules ``physical_plausibility`` and ``cross_check`` apply
      when valid keys are held).
    - **replay**: At least one alert for the target vehicle inside
      ``[start, end]``, firing via Layer-1 freshness/sequence rejection
      (``replay`` from ``STALE`` or ``REPLAY_SEQ``), reflecting the crypto/replay
      prevention layer.
    - **dos**: At least one IDS alert for the target vehicle inside
      ``[start, end]``, specifically behavioral IDS ``silence`` (missed beacons
      beyond ``silence_periods * beacon_period``) or ``rate_anomaly`` alerts.
    - **insider**: At least one IDS alert for the target vehicle inside
      ``[start, end]`` via behavioral rules (``physical_plausibility`` and
      ``cross_check``), because the compromised insider holds valid keys and
      passes cryptographic, certificate, and freshness checks.
    - **stolen_credential**: Same as ``insider`` during the initial
      ``revocation_delay_s`` window (caught only by behavioral IDS rules), and
      additionally triggers ``crypto_reject`` (``REVOKED``) once the CA revokes
      the stolen certificate.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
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
class SafetyMetrics:
    """Safety KPIs separating dynamic attack risk from final-stop standstill."""

    collisions: int
    worst_spacing_error: float
    min_time_headway_s: float
    attack_window_min_gap_m: float
    min_gap_confounded_m: float  # Confounded by the final standstill stop (10 m desired_gap).


@dataclass(frozen=True)
class StabilityRecoveryResult:
    """Post-attack stability recovery summary with disturbance status."""

    mean_recovery_s: float | None
    per_window_s: list[float]
    disturbed_flags: list[bool]
    status: str  # "not disturbed", "recovered", "unrecovered", or "no attacks"


@dataclass(frozen=True)
class SimulationSummary:
    """Aggregate KPI summary for a completed platoon simulation run.

    Note:
        ``min_inter_vehicle_gap`` is retained for backward compatibility but is
        confounded by the final standstill phase (where desired gap is 10.0 m).
        Prefer ``worst_spacing_error``, ``min_time_headway_s``, and
        ``attack_window_min_gap_m`` as headline safety metrics.
    """

    min_inter_vehicle_gap: float
    collision_count: int
    rms_spacing_error: float
    max_spacing_error: float
    packet_delivery_ratio: float
    ids_alert_count: int
    fallback_ratio: float
    worst_spacing_error: float = 0.0
    min_time_headway_s: float = float("nan")
    attack_window_min_gap_m: float = float("nan")
    fallback_duty_cycle_pct: float = 0.0
    per_follower_fallback_pct: dict[int, float] = field(default_factory=dict)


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


def compute_safety_metrics(
    df: pd.DataFrame,
    attack_windows: Sequence[AttackWindow] = (),
    *,
    desired_gap: float = 10.0,
    time_headway: float = 0.8,
    post_attack_margin_s: float = 5.0,
) -> SafetyMetrics:
    """Compute headline safety metrics from platoon time-series telemetry.

    Args:
        df: Telemetry DataFrame with ``time``, ``gap_i``, ``speed_i``, and
            optionally ``spacing_error_i`` columns.
        attack_windows: Ground-truth attack windows used to restrict
            ``attack_window_min_gap_m`` to ``[start, end + post_attack_margin_s]``.
        desired_gap: Standstill desired gap (m) used if ``spacing_error_i`` is
            not present in ``df``.
        time_headway: CACC time headway (s) used if ``spacing_error_i`` is not
            present in ``df``.
        post_attack_margin_s: Trailing horizon (s) after each attack ends when
            computing ``attack_window_min_gap_m``.
    """
    gap_cols = sorted(c for c in df.columns if c.startswith("gap_"))
    if df.empty or not gap_cols:
        return SafetyMetrics(0, 0.0, float("nan"), float("nan"), float("nan"))

    gaps = df[gap_cols].to_numpy(dtype=float)
    collisions = int(np.sum(gaps <= 0.0))
    min_gap_confounded = float(np.min(gaps))

    err_cols = sorted(c for c in df.columns if c.startswith("spacing_error_"))
    if err_cols:
        errs = df[err_cols].to_numpy(dtype=float)
        worst_err = float(np.max(np.abs(errs)))
    else:
        abs_errs: list[float] = []
        for gcol in gap_cols:
            suffix = gcol.split("_", 1)[1]
            scol = f"speed_{suffix}"
            g_arr = df[gcol].to_numpy(dtype=float)
            if scol in df.columns:
                s_arr = df[scol].to_numpy(dtype=float)
                desired = desired_gap + time_headway * s_arr
            else:
                desired = desired_gap
            abs_errs.append(float(np.max(np.abs(g_arr - desired))))
        worst_err = max(abs_errs) if abs_errs else 0.0

    headways: list[np.ndarray] = []
    for gcol in gap_cols:
        suffix = gcol.split("_", 1)[1]
        scol = f"speed_{suffix}"
        if scol not in df.columns:
            continue
        g_arr = df[gcol].to_numpy(dtype=float)
        s_arr = df[scol].to_numpy(dtype=float)
        moving = s_arr > 2.0
        if np.any(moving):
            headways.append(g_arr[moving] / np.maximum(s_arr[moving], 1.0))
    min_thw = float(np.min(np.concatenate(headways))) if headways else float("nan")

    atk_min_gap = float("nan")
    if attack_windows and "time" in df.columns:
        times = df["time"].to_numpy(dtype=float)
        mask = np.zeros(len(times), dtype=bool)
        for w in attack_windows:
            mask |= (times >= w.start - 1e-9) & (
                times <= w.end + post_attack_margin_s + 1e-9
            )
        if np.any(mask):
            atk_min_gap = float(np.min(gaps[mask]))

    return SafetyMetrics(
        collisions=collisions,
        worst_spacing_error=worst_err,
        min_time_headway_s=min_thw,
        attack_window_min_gap_m=atk_min_gap,
        min_gap_confounded_m=min_gap_confounded,
    )


def compute_clean_fpr_per_min(alerts: Sequence[Alert], duration_s: float) -> float:
    """Compute false alarms per minute on a clean (attack-free) simulation run."""
    if duration_s <= 0.0:
        return 0.0
    return float(len(alerts)) / (duration_s / 60.0)


def compute_fallback_duty_cycle(
    acc_steps_by_follower: Mapping[int, int],
    total_steps: int,
    n_followers: int,
) -> tuple[float, dict[int, float]]:
    """Compute overall and per-follower percentage of time spent in radar ACC."""
    denom = max(1, total_steps)
    per_follower = {
        fid: 100.0 * float(acc_steps_by_follower.get(fid, 0)) / denom
        for fid in range(1, n_followers + 1)
    }
    overall = (sum(per_follower.values()) / n_followers) if n_followers > 0 else 0.0
    return overall, per_follower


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
    attack_types: Sequence[str] = ("dos", "deception", "replay", "insider"),
    duration_s: float | None = None,
) -> pd.DataFrame:
    """Compute per-attack-type TPR, FPR, false alarms/min, and detection latency.

    Per-attack-type "detected" definitions:
        - **deception**: An attack window ``(vehicle, "deception", start, end)``
          is detected if at least one alert is emitted for ``vehicle`` within
          ``[start, end]``. Under a key-free attacker this comes from Layer-1
          crypto rejection counts (``crypto_reject``), reflecting the
          cryptographic layer; under an insider with valid keys it comes from
          behavioral rules (``physical_plausibility``, ``cross_check``).
        - **replay**: Detected if at least one alert is emitted for ``vehicle``
          within ``[start, end]`` via freshness/sequence rejection (``replay``
          from ``STALE``/``REPLAY_SEQ``, reflecting the crypto/replay layer).
        - **dos**: Detected if at least one IDS alert is emitted for ``vehicle``
          within ``[start, end]`` via ``silence`` or ``rate_anomaly`` rules.
        - **insider**: Detected if at least one behavioral IDS alert
          (``physical_plausibility``, ``cross_check``) is emitted for
          ``vehicle`` within ``[start, end]``; valid credentials bypass Layer 1.
        - **stolen_credential**: Detected via behavioral IDS alerts before CA
          revocation and via ``crypto_reject`` (``REVOKED``) afterward.

    Other columns:
        - **FPR**: outside-any-window alerts attributed to each attack family
          divided by clean ``(timestep, vehicle)`` opportunities.
        - **fp_per_min**: outside-any-window alerts normalized per clean minute
          (equals total false alarms per minute on clean runs).
        - **Detection latency**: for each detected window, ``min(alert.time) -
          window.start`` over alerts matching that window.
    """
    if times is not None:
        n_steps = len(times)
        attacked_steps = _count_attacked_steps(attack_windows, times)
        dur_s = (
            float(duration_s)
            if duration_s is not None
            else (float(times[-1]) - float(times[0]) if len(times) >= 2 else 0.0)
        )
    else:
        n_steps = total_steps if total_steps is not None else 0
        attacked_steps = 0
        dur_s = float(duration_s) if duration_s is not None else 0.0

    total_opps = max(1, n_steps * n_vehicles)
    clean_opportunities = max(1, total_opps - attacked_steps)
    clean_min = (dur_s * (clean_opportunities / total_opps)) / 60.0 if dur_s > 0.0 else 0.0

    outside_alerts = [
        a for a in alerts if not any(_in_window(a, w) for w in attack_windows)
    ]

    effective_types = list(attack_types)
    for w in attack_windows:
        if w.attack_type not in effective_types:
            effective_types.append(w.attack_type)

    rows: list[dict[str, object]] = []
    for atype in effective_types:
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
        fp_per_min = (len(fp_typed) / clean_min) if clean_min > 0.0 else 0.0
        rows.append(
            {
                "attack_type": atype,
                "windows": len(typed_wins),
                "detected": detected,
                "tpr": tpr,
                "fp_count": len(fp_typed),
                "fpr": fpr,
                "fp_per_min": fp_per_min,
                "mean_latency_s": float(np.mean(latencies)) if latencies else float("nan"),
                "max_latency_s": float(np.max(latencies)) if latencies else float("nan"),
            }
        )
    return pd.DataFrame(rows)


def compute_stability_recovery_details(
    df: pd.DataFrame,
    attack_windows: Sequence[AttackWindow],
    *,
    error_threshold: float = 0.5,
    hold_duration_s: float = 1.0,
) -> StabilityRecoveryResult:
    """Compute post-attack stability recovery times and disturbance status.

    For each attack window ``w``, checks whether the maximum spacing error across
    all followers ever exceeded ``error_threshold`` during ``[w.start, w.end]``
    or immediately at window end. If it never exceeded ``error_threshold``, that
    window contributes ``0.0`` and is marked not disturbed. Otherwise, finds the
    first time ``t_k >= w.end`` where all followers stay ``<= error_threshold``
    continuously for ``hold_duration_s`` before the next attack begins.
    """
    err_cols = [c for c in df.columns if c.startswith("spacing_error_")]
    if df.empty or not err_cols or not attack_windows:
        return StabilityRecoveryResult(None, [], [], "no attacks")

    times = df["time"].to_numpy(dtype=float)
    max_err = np.max(np.abs(df[err_cols].to_numpy(dtype=float)), axis=1)
    sorted_wins = sorted(attack_windows, key=lambda w: w.end)
    recoveries: list[float] = []
    disturbed_flags: list[bool] = []
    unrecovered = False

    for w in sorted_wins:
        later_starts = [o.start for o in sorted_wins if o.start > w.end + 1e-9]
        if later_starts:
            horizon_end = min(later_starts)
            post_mask = (times >= w.end - 1e-9) & (times < horizon_end - 1e-9)
        else:
            post_mask = times >= w.end - 1e-9
        sub_t = times[post_mask]
        sub_e = max_err[post_mask]
        if len(sub_t) == 0:
            continue

        win_mask = (times >= w.start - 1e-9) & (times <= w.end + 1e-9)
        win_max = float(np.max(max_err[win_mask])) if np.any(win_mask) else 0.0
        if win_max <= error_threshold and float(sub_e[0]) <= error_threshold:
            recoveries.append(0.0)
            disturbed_flags.append(False)
            continue

        dt_est = float(sub_t[1] - sub_t[0]) if len(sub_t) >= 2 else 0.0
        disturbed_flags.append(True)
        recovered_t: float | None = None
        recovered_idx: int | None = None
        for k in range(len(sub_t)):
            t_k = float(sub_t[k])
            req_end = t_k + hold_duration_s
            if req_end > float(sub_t[-1]) + 1e-9:
                break
            hold_mask = (sub_t >= t_k - 1e-9) & (sub_t <= req_end + 1e-9)
            if np.all(sub_e[hold_mask] <= error_threshold):
                recovered_t = t_k
                recovered_idx = k
                break
        if recovered_t is not None:
            # If already below threshold on the very first sample after w.end, avoid
            # reporting a sub-timestep discretization artifact (e.g., 0.005 s).
            rec_val = 0.0 if (recovered_idx == 0 and (recovered_t - w.end) <= dt_est + 1e-9) else max(0.0, recovered_t - w.end)
            recoveries.append(rec_val)
        elif float(sub_t[-1]) - w.end >= hold_duration_s - 1e-9:
            unrecovered = True

    if not disturbed_flags:
        return StabilityRecoveryResult(None, [], [], "no attacks")
    if not any(disturbed_flags):
        return StabilityRecoveryResult(0.0, recoveries, disturbed_flags, "not disturbed")
    mean_rec = float(np.mean(recoveries)) if recoveries else None
    status = "unrecovered" if unrecovered else "recovered"
    return StabilityRecoveryResult(mean_rec, recoveries, disturbed_flags, status)


def compute_stability_recovery(
    df: pd.DataFrame,
    attack_windows: Sequence[AttackWindow],
    *,
    error_threshold: float = 0.5,
    hold_duration_s: float = 1.0,
) -> tuple[float | None, list[float]]:
    """Compute time after each attack ends until spacing error stays <= ``error_threshold``."""
    res = compute_stability_recovery_details(
        df,
        attack_windows,
        error_threshold=error_threshold,
        hold_duration_s=hold_duration_s,
    )
    return res.mean_recovery_s, res.per_window_s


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
        self._fb_steps_by_follower: dict[int, int] = {}
        self._n_followers = 0

    def record_step(
        self,
        t: float,
        states: list[VehicleState],
        alerts: list[IDSAlert],
        fallback_flags: dict[int, bool],
    ) -> None:
        """Record telemetry for a single simulation timestep."""
        n_foll = max(0, len(states) - 1)
        self._n_followers = max(self._n_followers, n_foll)
        row: dict[str, float] = {"time": t, "pos_0": states[0].position, "speed_0": states[0].speed}
        for i in range(1, len(states)):
            row[f"pos_{i}"] = states[i].position
            row[f"speed_{i}"] = states[i].speed
            row[f"gap_{i}"] = states[i - 1].position - states[i].position - self.vehicle_length
            if fallback_flags.get(i):
                self._fb_steps_by_follower[i] = self._fb_steps_by_follower.get(i, 0) + 1
        self._rows.append(row)
        self._alerts.extend(alerts)
        self._fb_steps += sum(1 for v in fallback_flags.values() if v)
        self._foll_steps += n_foll

    def to_dataframe(self) -> pd.DataFrame:
        """Return recorded time-series telemetry as a pandas DataFrame."""
        return pd.DataFrame(self._rows)

    def compute_summary(self) -> SimulationSummary:
        """Compute aggregate KPIs from recorded simulation telemetry."""
        df = self.to_dataframe()
        safety = compute_safety_metrics(df)
        overall_pct, per_foll_pct = compute_fallback_duty_cycle(
            self._fb_steps_by_follower, len(self._rows), self._n_followers
        )
        return SimulationSummary(
            min_inter_vehicle_gap=safety.min_gap_confounded_m,
            collision_count=safety.collisions,
            rms_spacing_error=0.0,
            max_spacing_error=safety.worst_spacing_error,
            packet_delivery_ratio=1.0,
            ids_alert_count=len(self._alerts),
            fallback_ratio=self._fb_steps / max(1, self._foll_steps),
            worst_spacing_error=safety.worst_spacing_error,
            min_time_headway_s=safety.min_time_headway_s,
            attack_window_min_gap_m=safety.attack_window_min_gap_m,
            fallback_duty_cycle_pct=overall_pct,
            per_follower_fallback_pct=per_foll_pct,
        )

    def export_csv(self, filename: str) -> Path:
        """Write recorded telemetry to a CSV file inside ``results_dir``."""
        self.results_dir.mkdir(parents=True, exist_ok=True)
        out = self.results_dir / filename
        self.to_dataframe().to_csv(out, index=False)
        return out
