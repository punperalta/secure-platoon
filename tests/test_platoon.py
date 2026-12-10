"""Unit and baseline integration tests for platoon dynamics and simulation."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pandas as pd

from src.config import AppConfig, load_config
from src.simulate import run_simulation


def _cfg_with_dir(base: AppConfig, out_dir: Path) -> AppConfig:
    """Return a copy of ``base`` configured to write CSVs into ``out_dir``."""
    return replace(
        base,
        output=replace(base.output, results_dir=str(out_dir), save_csv=True, save_plots=False),
    )


def test_clean_run_no_collisions_and_gaps_settle(tmp_path: Path) -> None:
    """Clean baseline run has zero collisions and gaps settle near desired gap."""
    cfg = _cfg_with_dir(load_config("config.yaml"), tmp_path)
    res = run_simulation(cfg)

    assert res.summary.collision_count == 0
    assert res.summary.min_inter_vehicle_gap > 0.0

    df = pd.read_csv(res.csv_path)
    tail = df.iloc[-10:]
    for i in range(1, cfg.simulation.n_followers + 1):
        assert (tail[f"spacing_error_{i}"].abs() < 0.25).all()


def test_same_seed_gives_identical_csv(tmp_path: Path) -> None:
    """Two runs with the same config seed produce byte-identical CSV output."""
    base = load_config("config.yaml")
    res_a = run_simulation(_cfg_with_dir(base, tmp_path / "run_a"))
    res_b = run_simulation(_cfg_with_dir(base, tmp_path / "run_b"))

    assert res_a.csv_path is not None and res_b.csv_path is not None
    assert Path(res_a.csv_path).read_bytes() == Path(res_b.csv_path).read_bytes()
