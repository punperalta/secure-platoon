"""Rule-based Intrusion Detection System (IDS) for platoon beacons.

Evaluates incoming beacons against physical plausibility, kinematic
consistency, sequence-number continuity, and arrival-rate rules, and
determines when a follower should trigger safe fallback to local ACC.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.beacon import Beacon
from src.config import IDSConfig


@dataclass(frozen=True)
class IDSAlert:
    """Structured alert emitted when a beacon violates an IDS rule."""

    timestamp: float
    observer_id: int
    sender_id: int
    rule_name: str
    reason: str
    severity: float


class RuleBasedIDS:
    """Stateful rule-based anomaly detector for V2X platoon communications."""

    def __init__(self, config: IDSConfig) -> None:
        """Initialize IDS rule thresholds and per-sender tracking history."""
        raise NotImplementedError("RuleBasedIDS initialization is not yet implemented.")

    def inspect(
        self,
        observer_id: int,
        beacon: Beacon,
        arrival_time: float,
        radar_gap: float | None = None,
        radar_speed: float | None = None,
    ) -> list[IDSAlert]:
        """Evaluate a received beacon against physical and protocol rules."""
        raise NotImplementedError("IDS inspection is not yet implemented.")

    def should_fallback(self, observer_id: int) -> bool:
        """Return True if accumulated alerts warrant fallback to local ACC."""
        raise NotImplementedError("IDS fallback check is not yet implemented.")
