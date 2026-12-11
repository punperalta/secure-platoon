"""Unit tests for Step 4c metrics computation and --config presets."""

from __future__ import annotations

from dataclasses import replace
import math
from pathlib import Path

import pandas as pd
import pytest

from dashboard.app import _compute_fallback_pct_from_trust
from src.config import load_config
from src.ids import Alert
from src.metrics import (
    AttackWindow,
    compute_clean_fpr_per_min,
    compute_detection_table,
    compute_fallback_duty_cycle,
    compute_safety_metrics,
    compute_stability_recovery,
    compute_stability_recovery_details,
    extract_attack_windows,
)
from src.simulate import apply_config_preset, run_simulation


def test_detection_metrics_hand_built_example() -> None:
    """Verify exact TPR, FPR, and detection latency on a hand-built dataset."""
    times = [float(i) for i in range(10)]
    attack_log = pd.DataFrame(
        [
            {"time": 2.0, "vehicle": 0, "type": "dos", "start": 2.0, "end": 4.0},
            {"time": 3.0, "vehicle": 0, "type": "dos", "start": 2.0, "end": 4.0},
            {"time": 5.0, "vehicle": 1, "type": "deception", "start": 5.0, "end": 6.0},
            {"time": 7.0, "vehicle": 0, "type": "deception", "start": 7.0, "end": 8.0},
        ]
    )
    windows = extract_attack_windows(attack_log)
    assert len(windows) == 3

    alerts = [
        Alert(time=2.5, vehicle_id=0, rule_name="silence", severity=1.0),
        Alert(time=5.2, vehicle_id=1, rule_name="crypto_reject", severity=1.0),
        Alert(time=1.0, vehicle_id=1, rule_name="replay", severity=1.0),
    ]

    det = compute_detection_table(alerts, windows, times=times, n_vehicles=2)
    by_type = det.set_index("attack_type")

    assert by_type.loc["dos", "windows"] == 1
    assert by_type.loc["dos", "detected"] == 1
    assert by_type.loc["dos", "tpr"] == pytest.approx(1.0)
    assert by_type.loc["dos", "fp_count"] == 0
    assert by_type.loc["dos", "fpr"] == pytest.approx(0.0)
    assert by_type.loc["dos", "mean_latency_s"] == pytest.approx(0.5)

    assert by_type.loc["deception", "windows"] == 2
    assert by_type.loc["deception", "detected"] == 1
    assert by_type.loc["deception", "tpr"] == pytest.approx(0.5)
    assert by_type.loc["deception", "fp_count"] == 0
    assert by_type.loc["deception", "mean_latency_s"] == pytest.approx(0.2)

    assert by_type.loc["replay", "windows"] == 0
    assert math.isnan(by_type.loc["replay", "tpr"])
    assert by_type.loc["replay", "fp_count"] == 1
    # 20 total (step, vehicle) pairs - 7 attacked pairs = 13 clean opportunities
    assert by_type.loc["replay", "fpr"] == pytest.approx(1.0 / 13.0)


def test_stability_recovery_hand_built_example() -> None:
    """Verify time-to-regain-stability after attack windows end."""
    df = pd.DataFrame(
        {
            "time": [float(i) for i in range(11)],
            "spacing_error_1": [0.0, 0.1, 1.5, 2.0, 2.0, 1.2, 0.3, 0.2, 1.0, 0.4, 0.2],
        }
    )
    windows = [
        AttackWindow(vehicle=0, attack_type="dos", start=2.0, end=4.0),
        AttackWindow(vehicle=0, attack_type="deception", start=8.0, end=8.0),
    ]
    mean_rec, per_win = compute_stability_recovery(
        df, windows, error_threshold=0.5, hold_duration_s=1.0
    )
    assert per_win == pytest.approx([2.0, 1.0])
    assert mean_rec == pytest.approx(1.5)


def test_config_preset_mapping() -> None:
    """--config presets map cleanly to (security_on, ids_on, fallback_on)."""
    base = load_config("config.yaml")
    assert (
        apply_config_preset(base, "none").modes.security_on,
        apply_config_preset(base, "none").modes.ids_on,
        apply_config_preset(base, "none").modes.fallback_on,
    ) == (False, False, False)
    assert (
        apply_config_preset(base, "crypto").modes.security_on,
        apply_config_preset(base, "crypto").modes.ids_on,
        apply_config_preset(base, "crypto").modes.fallback_on,
    ) == (True, False, False)
    assert (
        apply_config_preset(base, "crypto_ids").modes.security_on,
        apply_config_preset(base, "crypto_ids").modes.ids_on,
        apply_config_preset(base, "crypto_ids").modes.fallback_on,
    ) == (True, True, False)
    assert (
        apply_config_preset(base, "full").modes.security_on,
        apply_config_preset(base, "full").modes.ids_on,
        apply_config_preset(base, "full").modes.fallback_on,
    ) == (True, True, True)


def test_safety_metrics_hand_built_example() -> None:
    """Verify worst spacing error, moving min time headway, and attack-window min gap."""
    # Window is [2.0, 4.0], so attack window + 5 s is [2.0, 9.0].
    # At t=0.0 (before attack), gap_1=5.0 at speed=10.0 -> THW=0.50 s, excluded from atk_min_gap.
    # At t=12.0 (final stop), speed=0.0 <= 2.0 and gap_1=2.0 -> confounded min_gap=2.0,
    # excluded from both moving THW (speed <= 2.0) and atk_min_gap (outside [2.0, 9.0]).
    df = pd.DataFrame(
        {
            "time": [0.0, 3.0, 6.0, 12.0],
            "gap_1": [5.0, 12.0, 8.0, 2.0],
            "speed_1": [10.0, 20.0, 10.0, 0.0],
            "spacing_error_1": [-1.0, 4.5, -2.0, 0.0],
            "gap_2": [18.0, 15.0, 10.0, 9.5],
            "speed_2": [10.0, 15.0, 20.0, 1.5],
            "spacing_error_2": [0.5, -3.0, 1.0, -0.5],
        }
    )
    windows = [AttackWindow(vehicle=0, attack_type="deception", start=2.0, end=4.0)]
    m = compute_safety_metrics(df, windows)

    assert m.collisions == 0
    assert m.worst_spacing_error == pytest.approx(4.5)
    # Moving rows (speed > 2.0):
    # f1: t=0 (5/10=0.5), t=3 (12/20=0.6), t=6 (8/10=0.8) -> min=0.5
    # f2: t=0 (18/10=1.8), t=3 (15/15=1.0), t=6 (10/20=0.5) -> min=0.5
    assert m.min_time_headway_s == pytest.approx(0.5)
    # Inside [2.0, 9.0] (t=3.0 and t=6.0): gaps are {12.0, 8.0, 15.0, 10.0} -> min=8.0
    assert m.attack_window_min_gap_m == pytest.approx(8.0)
    # Confounded min_gap sees the standstill gap=2.0 at t=12.0
    assert m.min_gap_confounded_m == pytest.approx(2.0)


def test_stability_recovery_not_disturbed_and_hold_period() -> None:
    """Verify 'not disturbed' returns 0.0 and hold period ignores transient dips."""
    # Case A: error never exceeds 0.5 -> 0.0 and "not disturbed"
    df_clean = pd.DataFrame(
        {
            "time": [0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
            "spacing_error_1": [0.1, 0.2, 0.4, 0.3, 0.2, 0.1, 0.0],
        }
    )
    win = [AttackWindow(vehicle=0, attack_type="dos", start=2.0, end=4.0)]
    res_clean = compute_stability_recovery_details(df_clean, win, error_threshold=0.5, hold_duration_s=1.0)
    assert res_clean.mean_recovery_s == pytest.approx(0.0)
    assert res_clean.per_window_s == pytest.approx([0.0])
    assert res_clean.disturbed_flags == [False]
    assert res_clean.status == "not disturbed"

    # Case B: disturbed to 1.2 at t=3.0; brief dip to 0.3 at t=5.0 fails 1.0 s hold because t=5.5 is 0.8;
    # true recovery starts at t=6.0 and holds through t=7.0 -> 6.0 - 4.0 = 2.0 s.
    df_dip = pd.DataFrame(
        {
            "time": [0.0, 2.0, 3.0, 4.0, 4.5, 5.0, 5.5, 6.0, 6.5, 7.0],
            "spacing_error_1": [0.0, 0.6, 1.2, 0.9, 0.7, 0.3, 0.8, 0.2, 0.1, 0.1],
        }
    )
    res_dip = compute_stability_recovery_details(df_dip, win, error_threshold=0.5, hold_duration_s=1.0)
    assert res_dip.mean_recovery_s == pytest.approx(2.0)
    assert res_dip.per_window_s == pytest.approx([2.0])
    assert res_dip.disturbed_flags == [True]
    assert res_dip.status == "recovered"


def test_clean_fpr_per_min_and_fallback_duty_cycle() -> None:
    """Verify false alarms per minute on clean runs and per-follower ACC duty cycle."""
    alerts = [
        Alert(time=10.0, vehicle_id=0, rule_name="silence", severity=1.0),
        Alert(time=45.0, vehicle_id=1, rule_name="cross_check", severity=2.0),
        Alert(time=90.0, vehicle_id=0, rule_name="silence", severity=1.0),
    ]
    assert compute_clean_fpr_per_min(alerts, duration_s=120.0) == pytest.approx(1.5)

    det = compute_detection_table(alerts, [], times=[0.0, 60.0, 120.0], n_vehicles=2, duration_s=120.0)
    by_type = det.set_index("attack_type")
    assert by_type.loc["dos", "fp_per_min"] == pytest.approx(1.0)
    assert by_type.loc["deception", "fp_per_min"] == pytest.approx(0.5)
    assert by_type.loc["replay", "fp_per_min"] == pytest.approx(0.0)

    overall_pct, per_foll = compute_fallback_duty_cycle({1: 25, 2: 50, 3: 0}, total_steps=100, n_followers=3)
    assert per_foll == {1: pytest.approx(25.0), 2: pytest.approx(50.0), 3: pytest.approx(0.0)}
    assert overall_pct == pytest.approx(25.0)


def test_alerts_log_export_and_dashboard_fallback_calc(tmp_path: Path) -> None:
    """Verify simulate.py exports alerts_log.csv and computes Step 8 summary fields."""
    base = load_config("config.yaml")
    cfg = replace(
        apply_config_preset(base, "full"),
        simulation=replace(base.simulation, sim_duration=20.0),
        attacks=replace(base.attacks, enabled=True, start_time=5.0, end_time=15.0, num_events=4),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )
    res = run_simulation(cfg)
    assert res.alerts_log_path is not None
    alerts_df = pd.read_csv(res.alerts_log_path)
    assert list(alerts_df.columns) == ["time", "vehicle_id", "rule_name", "severity"]
    assert len(alerts_df) == res.summary.ids_alert_count > 0

    assert res.summary.fallback_duty_cycle_pct == pytest.approx(res.summary.fallback_ratio * 100.0)
    assert len(res.summary.per_follower_fallback_pct) == cfg.simulation.n_followers
    assert math.isfinite(res.summary.min_time_headway_s)
    assert math.isfinite(res.summary.attack_window_min_gap_m)

    # Verify dashboard helper reconstructs fallback % accurately from trust_log.csv
    telem_df = pd.DataFrame({"time": [0.0, 5.0, 10.0], "gap_1": [10.0, 10.0, 10.0], "gap_2": [10.0, 10.0, 10.0]})
    trust_df = pd.DataFrame(
        [
            {"time": 2.0, "event_type": "controller_switch", "vehicle_id": 1, "controller_after": "acc"},
            {"time": 7.0, "event_type": "controller_switch", "vehicle_id": 1, "controller_after": "cacc"},
        ]
    )
    overall, per_foll = _compute_fallback_pct_from_trust(trust_df, telem_df)
    assert per_foll[1] == pytest.approx(50.0)
    assert per_foll[2] == pytest.approx(0.0)
    assert overall == pytest.approx(25.0)
