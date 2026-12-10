"""Batch experiment runner across V2X profiles, attacks, and defense modes.

Sweeps combinations of 6G vs. DSRC profiles, attack scenarios, and
``security_on`` / ``ids_on`` / ``fallback_on`` flags, storing CSV summaries
and time-series outputs into ``results/``.
"""

from __future__ import annotations

from pathlib import Path

from src.config import AppConfig


def run_experiment_matrix(base_config: AppConfig, output_dir: Path) -> None:
    """Execute the full experiment matrix and save CSV results."""
    raise NotImplementedError("Experiment matrix runner is not yet implemented.")


def main() -> None:
    """CLI entry point for running all benchmark experiments."""
    raise NotImplementedError("Experiment CLI is not yet implemented.")


if __name__ == "__main__":
    main()
