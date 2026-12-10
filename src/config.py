"""Configuration loader and typed dataclasses for ``config.yaml``.

Reads YAML configuration files into strongly-typed, immutable dataclasses
covering simulation timing, platoon dynamics, V2X network profiles,
cryptographic security parameters, attack schedules, IDS thresholds, and
runtime mode flags.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SimulationConfig:
    """Global simulation timing and deterministic RNG settings."""

    seed: int
    n_followers: int
    dt: float
    beacon_period: float
    sim_duration: float


@dataclass(frozen=True)
class ControllerGains:
    """Feedback and feedforward gains for longitudinal platoon control."""

    kp: float
    kd: float
    ka: float = 0.0


@dataclass(frozen=True)
class PlatoonConfig:
    """Physical and control parameters for platoon vehicles."""

    desired_gap: float
    time_headway: float
    vehicle_length: float
    initial_speed: float
    max_accel: float
    min_accel: float
    cacc_gains: ControllerGains
    fallback_acc_gains: ControllerGains


@dataclass(frozen=True)
class NetworkProfileConfig:
    """Latency and packet-loss profile for a V2X radio technology."""

    latency_min_ms: float
    latency_max_ms: float
    packet_loss_prob: float


@dataclass(frozen=True)
class NetworkConfig:
    """V2X channel configuration and named technology profiles."""

    active_profile: str
    profiles: dict[str, NetworkProfileConfig]


@dataclass(frozen=True)
class SecurityConfig:
    """Cryptographic freshness, key-ratchet, and certificate settings."""

    delta_T: float
    epoch_length: int
    cert_validity_s: float


@dataclass(frozen=True)
class AttackConfig:
    """Adversarial attack scheduler and payload injection parameters."""

    enabled: bool
    attack_type: str
    target_vehicle_id: int
    attacker_id: int
    start_time: float
    end_time: float
    bias_accel: float
    bias_position: float
    replay_delay_s: float
    dos_rate_hz: float


@dataclass(frozen=True)
class IDSConfig:
    """Rule-based Intrusion Detection System thresholds."""

    max_accel_jump: float
    max_speed_diff: float
    max_pos_error: float
    min_beacon_interval: float
    max_seq_gap: int
    anomaly_window: int
    fallback_trigger_count: int


@dataclass(frozen=True)
class ModesConfig:
    """Feature flags toggling security, IDS, and safe fallback control."""

    security_on: bool
    ids_on: bool
    fallback_on: bool


@dataclass(frozen=True)
class OutputConfig:
    """Output directory and artifact export flags."""

    results_dir: str
    save_csv: bool
    save_plots: bool


@dataclass(frozen=True)
class AppConfig:
    """Root configuration container loaded from ``config.yaml``."""

    simulation: SimulationConfig
    platoon: PlatoonConfig
    network: NetworkConfig
    security: SecurityConfig
    attacks: AttackConfig
    ids: IDSConfig
    modes: ModesConfig
    output: OutputConfig


def load_config(path: str | Path = "config.yaml") -> AppConfig:
    """Load and validate ``config.yaml`` into an :class:`AppConfig` instance."""
    raise NotImplementedError("Configuration loading is not yet implemented.")
