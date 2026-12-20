"""Vehicle longitudinal dynamics and platoon controllers (CACC & fallback ACC)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from src.beacon import Beacon
from src.config import PlatoonConfig

ControllerMode = Literal["cacc", "acc"]


@dataclass
class VehicleState:
    """Instantaneous longitudinal state of a single platoon vehicle."""

    vehicle_id: int
    position: float
    speed: float
    accel: float


class Vehicle:
    """Single platoon vehicle with longitudinal dynamics and switchable control."""

    def __init__(
        self,
        state: VehicleState,
        config: PlatoonConfig,
        mode: ControllerMode = "cacc",
    ) -> None:
        """Initialize a vehicle with its initial state, limits, and control mode."""
        self.state = state
        self._cfg = config
        self.mode: ControllerMode = mode

    def set_mode(self, mode: ControllerMode) -> None:
        """Switch the active longitudinal controller at runtime."""
        self.mode = mode

    def compute_cacc_accel(
        self,
        preceding_radar_gap: float,
        preceding_radar_speed: float,
        preceding_beacon: Beacon | None,
    ) -> float:
        """Compute desired acceleration using CACC and preceding V2X beacon."""
        desired = self._cfg.desired_gap + self._cfg.time_headway * self.state.speed
        gap_err = preceding_radar_gap - desired
        speed_err = preceding_radar_speed - self.state.speed
        pred_accel = preceding_beacon.accel if preceding_beacon is not None else 0.0
        g = self._cfg.cacc_gains
        return g.kp * gap_err + g.kd * speed_err + g.ka * pred_accel

    def compute_acc_accel(
        self,
        preceding_radar_gap: float,
        preceding_radar_speed: float,
    ) -> float:
        """Compute desired acceleration using local radar-only fallback ACC."""
        desired = self._cfg.desired_gap + self._cfg.time_headway * self.state.speed
        gap_err = preceding_radar_gap - desired
        speed_err = preceding_radar_speed - self.state.speed
        g = self._cfg.fallback_acc_gains
        return g.kp * gap_err + g.kd * speed_err

    def step(self, target_accel: float, dt: float) -> VehicleState:
        """Advance longitudinal kinematics by ``dt`` with first-order actuator ENGINE lag."""
        cmd = max(self._cfg.min_accel, min(self._cfg.max_accel, target_accel))
        alpha = min(1.0, dt / self._cfg.tau) if self._cfg.tau > 0.0 else 1.0
        new_accel = self.state.accel + alpha * (cmd - self.state.accel)
        new_speed = self.state.speed + new_accel * dt
        if new_speed <= 0.0:
            new_speed = 0.0
            new_accel = 0.0
        new_pos = self.state.position + 0.5 * (self.state.speed + new_speed) * dt
        self.state = VehicleState(self.state.vehicle_id, new_pos, new_speed, new_accel)
        return self.state


class Platoon:
    """Manages the ordered collection of leader and follower vehicles."""

    def __init__(self, n_followers: int, config: PlatoonConfig) -> None:
        """Initialize leader and follower vehicles at equilibrium spacing."""
        self.config = config
        eq_gap = config.desired_gap + config.time_headway * config.initial_speed
        stride = eq_gap + config.vehicle_length
        self.vehicles: list[Vehicle] = [
            Vehicle(
                VehicleState(
                    vehicle_id=i,
                    position=(n_followers - i) * stride,
                    speed=config.initial_speed,
                    accel=0.0,
                ),
                config,
            )
            for i in range(n_followers + 1)
        ]
        self.collisions: list[tuple[float, int, float]] = []

    def leader_target_speed(self, t: float) -> float:
        """CRUISE CONTROL: Return the configured leader target speed at simulation time ``t``."""
        target = self.config.initial_speed
        for start_t, speed in self.config.leader_profile:
            if t >= start_t:
                target = speed
        return target

    def step(
        self,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ) -> list[VehicleState]:
        """Advance all vehicles synchronously by one simulation step."""
        leader = self.vehicles[0]
        cmds = [0.6 * (self.leader_target_speed(t) - leader.state.speed)]
        for i in range(1, len(self.vehicles)):
            curr, pred = self.vehicles[i], self.vehicles[i - 1].state
            gap = pred.position - curr.state.position - self.config.vehicle_length
            mode: ControllerMode = "acc" if use_fallback.get(i, curr.mode == "acc") else "cacc"
            curr.set_mode(mode)
            if mode == "acc":
                cmds.append(curr.compute_acc_accel(gap, pred.speed))
            else:
                cmds.append(curr.compute_cacc_accel(gap, pred.speed, received_beacons.get(i)))

        states = [veh.step(cmd, dt) for veh, cmd in zip(self.vehicles, cmds)]
        for i in range(1, len(states)):
            gap = states[i - 1].position - states[i].position - self.config.vehicle_length
            if gap <= 0.0:
                self.collisions.append((t, i, gap))
        return states
