"""Adversarial attack scheduler and V2X payload injectors.

Generates hybrid cyber-attack schedules (DoS, deception, replay) using a
scrambled Sobol quasi-random sequence seeded by the simulation's explicit
``numpy.random.Generator``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats.qmc import Sobol

from src.beacon import Beacon
from src.config import AttackConfig
from src.network import Packet
from src.security import (
    deserialize_sealed_beacon,
    deserialize_signed_beacon,
    serialize_sealed_beacon,
    serialize_signed_beacon,
)


@dataclass(frozen=True)
class ScheduledAttack:
    """Single Sobol-scheduled attack window targeting a vehicle."""

    start_time: float
    end_time: float
    target_vehicle_id: int
    attack_type: str


@dataclass(frozen=True)
class AttackLogEntry:
    """Ground-truth log record of an attack action applied to a packet."""

    time: float
    vehicle: int
    type: str
    start: float
    end: float


class AttackScheduler:
    """Sobol-based attack scheduler and DoS/deception/replay packet injector."""

    def __init__(
        self,
        config: AttackConfig,
        rng: np.random.Generator,
        n_followers: int = 5,
    ) -> None:
        """Build a deterministic Sobol attack schedule using ``rng``."""
        self._config = config
        self._n_followers = n_followers
        self._history: dict[int, list[tuple[float, bytes]]] = {}
        self.logs: list[AttackLogEntry] = []
        self.schedule: list[ScheduledAttack] = self._build_schedule(rng)

    def _build_schedule(self, rng: np.random.Generator) -> list[ScheduledAttack]:
        """Generate Sobol-sampled attack windows within configured bounds."""
        cfg = self._config
        if not cfg.enabled or cfg.num_events <= 0 or not cfg.attack_types:
            return []
        m = max(1, (cfg.num_events - 1).bit_length())
        samples = Sobol(d=4, scramble=True, seed=rng).random_base2(m)[: cfg.num_events]
        events: list[ScheduledAttack] = []
        fixed_type = cfg.attack_type if cfg.attack_type in ("dos", "deception", "replay") else None
        for u_start, u_dur, u_target, u_type in samples:
            dur = cfg.min_duration_s + float(u_dur) * (cfg.max_duration_s - cfg.min_duration_s)
            max_start = max(cfg.start_time, cfg.end_time - dur)
            start = cfg.start_time + float(u_start) * (max_start - cfg.start_time)
            end = min(cfg.end_time, start + dur)
            target = min(self._n_followers - 1, int(float(u_target) * self._n_followers))
            atype = fixed_type or cfg.attack_types[min(len(cfg.attack_types) - 1, int(float(u_type) * len(cfg.attack_types)))]
            events.append(ScheduledAttack(round(start, 4), round(end, 4), target, atype))
        return sorted(events, key=lambda e: (e.start_time, e.target_vehicle_id, e.attack_type))

    def active_events(self, t: float) -> list[ScheduledAttack]:
        """Return all scheduled attack windows active at time ``t``."""
        return [e for e in self.schedule if e.start_time <= t <= e.end_time]

    def tamper_beacon(self, beacon: Beacon) -> Beacon:
        """Apply deception offsets/scaling to a beacon without any valid key."""
        cfg = self._config
        return Beacon(
            sender_id=beacon.sender_id,
            seq=beacon.seq,
            timestamp=beacon.timestamp,
            position=beacon.position + cfg.bias_position,
            speed=max(0.0, beacon.speed + cfg.bias_speed),
            accel=beacon.accel * cfg.scale_accel + cfg.bias_accel,
        )

    def tamper_payload(self, payload: bytes, secured: bool = False) -> bytes:
        """Tamper beacon bytes without keys; secured mode invalidates sig/AEAD."""
        if not secured:
            return self.tamper_beacon(Beacon.from_bytes(payload)).to_bytes()
        if payload.startswith(b"SBv1:"):
            beacon, old_sig, cert = deserialize_signed_beacon(payload)
            return serialize_signed_beacon(self.tamper_beacon(beacon), old_sig, cert)
        if payload.startswith(b"SLv1:"):
            sealed = deserialize_sealed_beacon(payload)
            ct = bytearray(sealed.ciphertext)
            if ct:
                ct[0] ^= 0xFF
            tampered = type(sealed)(
                ephemeral_pubkey=sealed.ephemeral_pubkey,
                nonce=sealed.nonce,
                ciphertext=bytes(ct),
                epoch_id=sealed.epoch_id,
                sender_id=sealed.sender_id,
            )
            return serialize_sealed_beacon(tampered)
        buf = bytearray(payload)
        if buf:
            buf[len(buf) // 2] ^= 0xFF
        return bytes(buf)

    def _pick_replay_payload(self, sender_id: int, t: float) -> bytes | None:
        """Select a previously recorded legitimate payload for replay."""
        records = self._history.get(sender_id, [])
        cutoff = t - self._config.replay_delay_s
        delayed = [p for rec_t, p in records if rec_t <= cutoff]
        if delayed:
            return delayed[-1]
        earlier = [p for rec_t, p in records if rec_t < t]
        return earlier[0] if earlier else None

    def on_packet(self, pkt: Packet, secured: bool = False) -> Packet | None:
        """Channel hook: record clean packets, then drop, tamper, or replay."""
        self._history.setdefault(pkt.sender_id, []).append((pkt.send_time, pkt.payload))
        active = self.active_events(pkt.send_time)
        for ev in active:
            if ev.attack_type == "dos" and ev.target_vehicle_id in (pkt.sender_id, pkt.receiver_id):
                self.logs.append(AttackLogEntry(pkt.send_time, ev.target_vehicle_id, "dos", ev.start_time, ev.end_time))
                return None
        for ev in active:
            if ev.attack_type == "deception" and ev.target_vehicle_id == pkt.sender_id:
                self.logs.append(AttackLogEntry(pkt.send_time, ev.target_vehicle_id, "deception", ev.start_time, ev.end_time))
                return Packet(pkt.sender_id, pkt.receiver_id, pkt.send_time, pkt.delivery_time, self.tamper_payload(pkt.payload, secured))
        for ev in active:
            if ev.attack_type == "replay" and ev.target_vehicle_id == pkt.sender_id:
                replayed = self._pick_replay_payload(pkt.sender_id, pkt.send_time)
                if replayed is not None:
                    self.logs.append(AttackLogEntry(pkt.send_time, ev.target_vehicle_id, "replay", ev.start_time, ev.end_time))
                    return Packet(pkt.sender_id, pkt.receiver_id, pkt.send_time, pkt.delivery_time, replayed)
        return pkt

    def export_log(self, path: str | Path) -> Path:
        """Write ground-truth attack log entries to CSV."""
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        cols = ["time", "vehicle", "type", "start", "end"]
        df = pd.DataFrame([asdict(entry) for entry in self.logs], columns=cols)
        df.to_csv(out, index=False)
        return out
