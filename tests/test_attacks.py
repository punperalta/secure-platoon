"""Unit and integration tests for Sobol attack scheduling and injectors."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd

from src.attacks import AttackScheduler
from src.config import load_config
from src.simulate import run_simulation


def test_same_seed_gives_same_schedule() -> None:
    """Identical RNG seeds produce identical Sobol attack schedules."""
    cfg = load_config("config.yaml")
    atk_cfg = replace(cfg.attacks, enabled=True)

    sched_a = AttackScheduler(atk_cfg, np.random.default_rng(123), cfg.simulation.n_followers)
    sched_b = AttackScheduler(atk_cfg, np.random.default_rng(123), cfg.simulation.n_followers)

    assert sched_a.schedule == sched_b.schedule
    assert len(sched_a.schedule) == atk_cfg.num_events


def test_schedule_respects_config_bounds() -> None:
    """All scheduled events respect time, duration, target, and type bounds."""
    cfg = load_config("config.yaml")
    atk_cfg = replace(cfg.attacks, enabled=True)
    sched = AttackScheduler(atk_cfg, np.random.default_rng(7), cfg.simulation.n_followers)

    assert len(sched.schedule) == atk_cfg.num_events
    for ev in sched.schedule:
        dur = ev.end_time - ev.start_time
        assert atk_cfg.start_time - 1e-6 <= ev.start_time <= ev.end_time <= atk_cfg.end_time + 1e-6
        assert atk_cfg.min_duration_s - 1e-3 <= dur <= atk_cfg.max_duration_s + 1e-3
        assert 0 <= ev.target_vehicle_id < cfg.simulation.n_followers
        assert ev.attack_type in atk_cfg.attack_types


def test_attack_log_matches_injected_events(tmp_path: Path) -> None:
    """Ground-truth attack_log.csv matches the Sobol-scheduled active events."""
    base = load_config("config.yaml")
    cfg = replace(
        base,
        attacks=replace(base.attacks, enabled=True),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )
    res = run_simulation(cfg)
    assert res.attack_log_path is not None

    log_df = pd.read_csv(res.attack_log_path)
    assert list(log_df.columns) == ["time", "vehicle", "type", "start", "end"]
    assert not log_df.empty
    assert ((log_df["time"] >= log_df["start"]) & (log_df["time"] <= log_df["end"])).all()

    sched = AttackScheduler(
        cfg.attacks,
        np.random.default_rng(cfg.simulation.seed),
        cfg.simulation.n_followers,
    )
    sched_keys = {(e.target_vehicle_id, e.attack_type, e.start_time, e.end_time) for e in sched.schedule}
    logged_keys = {
        (int(r.vehicle), str(r.type), float(r.start), float(r.end))
        for r in log_df.itertuples(index=False)
    }
    assert logged_keys.issubset(sched_keys)
    assert len(logged_keys) == len(sched_keys)
