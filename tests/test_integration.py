"""Integration tests verifying secured V2X filtering before platoon controllers."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pandas as pd
import pytest

from src.beacon import Beacon
from src.config import load_config
from src.platoon import Platoon
from src.security import RejectReason
import src.simulate as sim_mod


def test_tampered_beacons_never_reach_controller(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With security_on=True, deception-tampered beacons are rejected before CACC."""
    observed: list[tuple[float, int, Beacon]] = []
    orig_step = Platoon.step

    def spy_step(
        self: Platoon,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ):
        for fid, b in received_beacons.items():
            if b is not None:
                observed.append((t, fid, b))
        return orig_step(self, t, dt, received_beacons, use_fallback)

    monkeypatch.setattr(Platoon, "step", spy_step)

    base = load_config("config.yaml")
    cfg = replace(
        base,
        simulation=replace(base.simulation, sim_duration=30.0),
        attacks=replace(
            base.attacks,
            enabled=True,
            attack_type="deception",
            start_time=5.0,
            end_time=25.0,
            num_events=6,
            bias_accel=50.0,
        ),
        modes=replace(base.modes, security_on=True, ids_on=False, fallback_on=False),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )

    res = sim_mod.run_simulation(cfg)
    assert res.reject_counts.get(RejectReason.BAD_SIG.value, 0) > 0
    assert res.reject_counts.get(RejectReason.DECRYPT_FAIL.value, 0) > 0

    for _, _, beacon in observed:
        assert cfg.platoon.min_accel <= beacon.accel <= cfg.platoon.max_accel


def test_replayed_beacons_never_reach_controller(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With security_on=True, replayed beacons are rejected and never reverse seq."""
    observed_seqs: dict[int, list[int]] = {}
    orig_step = Platoon.step

    def spy_step(
        self: Platoon,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ):
        for fid, b in received_beacons.items():
            if b is not None:
                observed_seqs.setdefault(fid, []).append(b.seq)
        return orig_step(self, t, dt, received_beacons, use_fallback)

    monkeypatch.setattr(Platoon, "step", spy_step)

    base = load_config("config.yaml")
    cfg = replace(
        base,
        simulation=replace(base.simulation, sim_duration=45.0),
        security=replace(base.security, epoch_length=10),
        attacks=replace(
            base.attacks,
            enabled=True,
            attack_type="replay",
            start_time=5.0,
            end_time=40.0,
            num_events=6,
            replay_delay_s=2.0,
        ),
        modes=replace(base.modes, security_on=True, ids_on=False, fallback_on=False),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )

    res = sim_mod.run_simulation(cfg)
    assert res.security_log_path is not None
    sec_df = pd.read_csv(res.security_log_path)
    assert sec_df["epoch"].max() >= 3
    stale_or_replay = (
        res.reject_counts.get(RejectReason.STALE.value, 0)
        + res.reject_counts.get(RejectReason.REPLAY_SEQ.value, 0)
    )
    assert stale_or_replay > 0

    for seqs in observed_seqs.values():
        assert seqs == sorted(seqs)


def test_fallback_switches_and_recovers_and_respects_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IDS+fallback switches CACC -> ACC under attack, recovers, and respects flags."""
    observed_modes: list[tuple[float, dict[int, bool]]] = []
    orig_step = Platoon.step

    def spy_step(
        self: Platoon,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ):
        observed_modes.append((t, dict(use_fallback)))
        return orig_step(self, t, dt, received_beacons, use_fallback)

    monkeypatch.setattr(Platoon, "step", spy_step)

    base = load_config("config.yaml")
    atk_cfg = replace(
        base.attacks,
        enabled=True,
        attack_type="deception",
        start_time=5.0,
        end_time=10.0,
        num_events=4,
    )
    # 1) ids_on=True, fallback_on=True -> switches to ACC and recovers to CACC
    cfg_both = replace(
        base,
        simulation=replace(base.simulation, sim_duration=20.0),
        attacks=atk_cfg,
        modes=replace(base.modes, security_on=True, ids_on=True, fallback_on=True),
        output=replace(base.output, results_dir=str(tmp_path / "both"), save_csv=True, save_plots=False),
    )
    res_both = sim_mod.run_simulation(cfg_both)
    assert res_both.controller_switches >= 2
    assert res_both.summary.fallback_ratio > 0.0
    assert any(any(m.values()) for _, m in observed_modes)
    # After recovery window (last second of 20 s run), controllers have switched back to CACC
    assert not any(any(m.values()) for t_s, m in observed_modes if t_s >= 18.0)

    trust_df = pd.read_csv(res_both.trust_log_path)
    assert "cacc" in set(trust_df["controller_before"])
    assert "acc" in set(trust_df["controller_after"])
    assert "cacc" in set(trust_df["controller_after"])

    # 2) ids_on=True, fallback_on=False -> trust logs transitions, zero controller switches
    observed_modes.clear()
    cfg_no_fb = replace(
        cfg_both,
        modes=replace(base.modes, security_on=True, ids_on=True, fallback_on=False),
        output=replace(base.output, results_dir=str(tmp_path / "no_fb"), save_csv=True, save_plots=False),
    )
    res_no_fb = sim_mod.run_simulation(cfg_no_fb)
    assert res_no_fb.summary.ids_alert_count > 0
    assert res_no_fb.controller_switches == 0
    assert res_no_fb.summary.fallback_ratio == 0.0
    trust_no_fb = pd.read_csv(res_no_fb.trust_log_path)
    assert (trust_no_fb["event_type"] == "trust_change").any()
    assert not (trust_no_fb["event_type"] == "controller_switch").any()

    # 3) ids_on=False, fallback_on=True -> zero IDS alerts and zero switches
    cfg_no_ids = replace(
        cfg_both,
        modes=replace(base.modes, security_on=True, ids_on=False, fallback_on=True),
        output=replace(base.output, results_dir=str(tmp_path / "no_ids"), save_csv=True, save_plots=False),
    )
    res_no_ids = sim_mod.run_simulation(cfg_no_ids)
    assert res_no_ids.summary.ids_alert_count == 0
    assert res_no_ids.controller_switches == 0
