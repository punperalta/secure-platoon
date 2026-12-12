"""Smoke tests for Step 10 experiment runners and publication plots."""

from __future__ import annotations

import inspect
from pathlib import Path

import pandas as pd
import yaml

from experiments.plots import generate_all_plots
from experiments.run_all import (
    INTENSITY_LEVELS,
    PER_ATTACK_TYPES,
    run_intensity_sweep,
    run_per_attack_comparison,
    run_verify_scaling,
)


def _write_short_config(dst: Path) -> Path:
    """Create a fast 10 s config copy for smoke-testing experiment runners."""
    raw = yaml.safe_load(Path("config.yaml").read_text(encoding="utf-8"))
    raw["simulation"]["sim_duration"] = 10.0
    raw["attacks"]["start_time"] = 2.0
    raw["attacks"]["end_time"] = 8.0
    raw["attacks"]["num_events"] = 2
    raw["attacks"]["min_duration_s"] = 1.5
    raw["attacks"]["max_duration_s"] = 2.5
    dst.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return dst


def test_run_verify_scaling_defaults_and_ci(tmp_path: Path) -> None:
    """Default signature covers [5, 10, 20, 30, 50] with 100+ repeats and outputs CI columns."""
    sig = inspect.signature(run_verify_scaling)
    assert sig.parameters["sizes"].default == (5, 10, 20, 30, 50)
    assert sig.parameters["n_repeats"].default >= 100

    df = run_verify_scaling(tmp_path, sizes=(5, 10), n_repeats=5)
    assert (tmp_path / "verify_scaling.csv").exists()
    assert list(df["platoon_size"]) == [5, 10]
    for col in (
        "sign_total_ms",
        "sign_total_ci95_ms",
        "seq_total_ms",
        "seq_total_ci95_ms",
        "batch_total_ms",
        "batch_total_ci95_ms",
    ):
        assert col in df.columns
        assert (df[col] >= 0.0).all()


def test_intensity_sweep_per_attack_and_plots(tmp_path: Path) -> None:
    """Intensity sweep, per-attack comparison, and Step 10 plots run end-to-end."""
    cfg_path = _write_short_config(tmp_path / "short_config.yaml")
    out_dir = tmp_path / "results"
    out_dir.mkdir()

    sweep_df = run_intensity_sweep(cfg_path, [42], out_dir, workers=2)
    assert (out_dir / "intensity_sweep.csv").exists()
    assert set(sweep_df["bias_accel"]) == set(INTENSITY_LEVELS)
    assert set(sweep_df["config"]) == {"none", "crypto", "crypto_ids", "full"}
    assert "had_collision" in sweep_df.columns
    assert "worst_spacing_error" in sweep_df.columns

    per_atk_df = run_per_attack_comparison(cfg_path, [42], out_dir, workers=2)
    assert (out_dir / "per_attack.csv").exists()
    assert set(per_atk_df["attack_type"]) == set(PER_ATTACK_TYPES)
    assert set(per_atk_df["config"]) == {"none", "crypto", "crypto_ids", "full"}

    run_verify_scaling(out_dir, sizes=(5, 10), n_repeats=4)
    figs = generate_all_plots(out_dir, quick=True)
    fig_names = {p.name for p in figs}
    assert "intensity_sweep.png" in fig_names
    assert "per_attack_comparison.png" in fig_names
    assert "verify_time_scaling.png" in fig_names
