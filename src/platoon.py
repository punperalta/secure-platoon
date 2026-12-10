"""Vehicle longitudinal dynamics and platoon controllers (CACC & fallback ACC).

Models a string of vehicles (1 leader + ``n_followers``) with longitudinal
kinematics, actuator saturation, leader speed/acceleration profiles,
cooperative CACC using V2X beacons, and radar-only fallback ACC.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.beacon import Beacon
from src.config import PlatoonConfig


@dataclass
class VehicleState:
    """Instantaneous longitudinal state of a single platoon vehicle."""

    vehicle_id: int
    position: float
    speed: float
    accel: float


class Vehicle:
    """Single platoon vehicle with longitudinal dynamics and control mode."""

    def __init__(self, state: VehicleState, config: PlatoonConfig) -> None:
        """Initialize a vehicle with its initial state and physical limits."""
        raise NotImplementedError("Vehicle initialization is not yet implemented.")

    def compute_cacc_accel(
        self,
        preceding_radar_gap: float,
        preceding_radar_speed: float,
        preceding_beacon: Beacon | None,
    ) -> float:
        """Compute desired acceleration using CACC and preceding V2X beacon."""
        raise NotImplementedError("CACC control law is not yet implemented.")

    def compute_acc_accel(
        self,
        preceding_radar_gap: float,
        preceding_radar_speed: float,
    ) -> float:
        """Compute desired acceleration using local radar-only fallback ACC."""
        raise NotImplementedError("Fallback ACC control law is not yet implemented.")

    def step(self, target_accel: float, dt: float) -> VehicleState:
        """Advance longitudinal kinematics by ``dt`` seconds."""
        raise NotImplementedError("Vehicle kinematics step is not yet implemented.")


class Platoon:
    """Manages the ordered collection of leader and follower vehicles."""

    def __init__(self, n_followers: int, config: PlatoonConfig) -> None:
        """Initialize leader and follower vehicles with nominal spacing."""
        raise NotImplementedError("Platoon initialization is not yet implemented.")

    def step(
        self,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ) -> list[VehicleState]:
        """Advance all vehicles by one simulation step."""
        raise NotImplementedError("Platoon step is not yet implemented.")
