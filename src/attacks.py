"""Adversarial attack scheduler and V2X payload injectors.

Supports scheduled spoofing, replay, DoS flooding, and falsification/MITM
attacks during configured simulation windows using an explicit
``numpy.random.Generator``.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from src.beacon import Beacon
from src.config import AttackConfig


@dataclass(frozen=True)
class AttackEvent:
    """Record describing an injected or modified adversarial packet."""

    timestamp: float
    attack_type: str
    target_vehicle_id: int
    injected_payload: bytes


class AttackScheduler:
    """Coordinates active attack windows and modifies or injects V2X traffic."""

    def __init__(
        self,
        config: AttackConfig,
        rng: np.random.Generator,
    ) -> None:
        """Initialize the attack scheduler with config and explicit RNG."""
        raise NotImplementedError("AttackScheduler initialization is not yet implemented.")

    def is_active(self, t: float) -> bool:
        """Return True if an attack is active at simulation time ``t``."""
        raise NotImplementedError("Attack schedule check is not yet implemented.")

    def tamper_beacon(self, beacon: Beacon, t: float) -> Beacon:
        """Apply falsification or modification to a legitimate beacon."""
        raise NotImplementedError("Beacon tampering is not yet implemented.")

    def generate_injected_packets(self, t: float) -> list[AttackEvent]:
        """Generate spoofed, replayed, or DoS packets for time ``t``."""
        raise NotImplementedError("Packet injection is not yet implemented.")
