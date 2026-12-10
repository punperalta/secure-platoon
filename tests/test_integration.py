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
