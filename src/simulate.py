"""Main simulation loop wiring platoon, V2X network, security, attacks, and IDS.

Creates the single global ``numpy.random.Generator`` from ``config.yaml``
and passes it explicitly to all stochastic components.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from src.config import AppConfig
from src.metrics import SimulationSummary


@dataclass(frozen=True)
class SimulationResult:
    """Container holding the summary KPIs and output paths of a simulation run."""

    summary: SimulationSummary
    csv_path: str | None


def create_rng(seed: int) -> np.random.Generator:
    """Create the single deterministic NumPy Generator for the simulation."""
    raise NotImplementedError("RNG creation is not yet implemented.")


def run_simulation(config: AppConfig) -> SimulationResult:
    """Execute a complete platoon simulation from ``t=0`` to ``sim_duration``."""
    raise NotImplementedError("Simulation loop is not yet implemented.")


def main() -> None:
    """CLI entry point for running a single configured simulation."""
    raise NotImplementedError("CLI entry point is not yet implemented.")


if __name__ == "__main__":
    main()
