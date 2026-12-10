"""Unit tests for Step 4c metrics computation and --config presets."""

from __future__ import annotations

import math

import pandas as pd
import pytest

from src.config import load_config
from src.ids import Alert
from src.metrics import (
    AttackWindow,
    compute_detection_table,
    compute_stability_recovery,
    extract_attack_windows,
)
from src.simulate import apply_config_preset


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
