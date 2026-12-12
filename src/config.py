"""Configuration loader and typed dataclasses for ``config.yaml``.

Reads YAML configuration files into strongly-typed, immutable dataclasses
covering simulation timing, platoon dynamics, V2X network profiles,
cryptographic security parameters, attack schedules, IDS thresholds, and
runtime mode flags.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class SimulationConfig:
    """Global simulation timing and deterministic RNG settings."""

    seed: int
    n_followers: int
    dt: float
    beacon_period: float
    sim_duration: float
    stability_error_threshold: float = 0.5
    stability_hold_s: float = 1.0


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
    tau: float
    leader_profile: tuple[tuple[float, float], ...]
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
    num_events: int
    min_duration_s: float
    max_duration_s: float
    attack_types: tuple[str, ...]
    bias_accel: float
    bias_speed: float
    bias_position: float
    scale_accel: float
    replay_delay_s: float
    dos_rate_hz: float
    insider_bias_accel: float = 2.5
    insider_bias_speed: float = -3.0
    insider_bias_position: float = 3.5
    insider_scale_accel: float = 1.0
    stolen_credential: bool = False
    revocation_delay_s: float = 1.5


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
    crypto_reject_threshold: int = 1
    replay_reject_threshold: int = 1
    max_implied_accel: float = 5.5
    max_gap_mismatch: float = 2.0
    silence_periods: int = 3
    rate_window_s: float = 1.0
    max_beacons_in_window: int = 15
    trust_window_s: float = 2.0
    suspect_alert_threshold: int = 2
    suspect_severity_threshold: float = 2.0
    untrusted_alert_threshold: int = 5
    untrusted_severity_threshold: float = 5.0
    recovery_clean_s: float = 3.0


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
    raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    pl = raw["platoon"]
    profiles = {
        name: NetworkProfileConfig(**vals)
        for name, vals in raw["network"]["profiles"].items()
    }
    atk = raw["attacks"]
    return AppConfig(
        simulation=SimulationConfig(**raw["simulation"]),
        platoon=PlatoonConfig(
            desired_gap=pl["desired_gap"],
            time_headway=pl["time_headway"],
            vehicle_length=pl["vehicle_length"],
            initial_speed=pl["initial_speed"],
            max_accel=pl["max_accel"],
            min_accel=pl["min_accel"],
            tau=pl["tau"],
            leader_profile=tuple((float(t), float(v)) for t, v in pl["leader_profile"]),
            cacc_gains=ControllerGains(**pl["cacc_gains"]),
            fallback_acc_gains=ControllerGains(**pl["fallback_acc_gains"]),
        ),
        network=NetworkConfig(
            active_profile=raw["network"]["active_profile"],
            profiles=profiles,
        ),
        security=SecurityConfig(**raw["security"]),
        attacks=AttackConfig(
            enabled=bool(atk["enabled"]),
            attack_type=str(atk["attack_type"]),
            target_vehicle_id=int(atk["target_vehicle_id"]),
            attacker_id=int(atk["attacker_id"]),
            start_time=float(atk["start_time"]),
            end_time=float(atk["end_time"]),
            num_events=int(atk["num_events"]),
            min_duration_s=float(atk["min_duration_s"]),
            max_duration_s=float(atk["max_duration_s"]),
            attack_types=tuple(str(t) for t in atk["attack_types"]),
            bias_accel=float(atk["bias_accel"]),
            bias_speed=float(atk["bias_speed"]),
            bias_position=float(atk["bias_position"]),
            scale_accel=float(atk["scale_accel"]),
            replay_delay_s=float(atk["replay_delay_s"]),
            dos_rate_hz=float(atk["dos_rate_hz"]),
            insider_bias_accel=float(atk.get("insider_bias_accel", 2.5)),
            insider_bias_speed=float(atk.get("insider_bias_speed", -3.0)),
            insider_bias_position=float(atk.get("insider_bias_position", 3.5)),
            insider_scale_accel=float(atk.get("insider_scale_accel", 1.0)),
            stolen_credential=bool(atk.get("stolen_credential", False)),
            revocation_delay_s=float(atk.get("revocation_delay_s", 1.5)),
        ),
        ids=IDSConfig(**raw["ids"]),
        modes=ModesConfig(**raw["modes"]),
        output=OutputConfig(**raw["output"]),
    )
