"""Simulation loop wiring platoon, V2X network, attacks, and cryptographic security."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
import struct

import matplotlib
import numpy as np
import pandas as pd

from src.attacks import AttackScheduler
from src.beacon import Beacon
from src.config import AppConfig, load_config
from src.metrics import SimulationSummary
from src.network import Packet, V2XChannel
from src.platoon import Platoon, VehicleState
from src.security import (
    CertificateAuthority,
    LeaderKeyManager,
    RejectReason,
    SecurityReceiverState,
    VehicleIdentity,
    deserialize_sealed_beacon,
    deserialize_signed_beacon,
    process_beacon,
    seal,
    serialize_sealed_beacon,
    serialize_signed_beacon,
    sign_beacon,
    verify_beacon_sig_reason,
)

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


@dataclass(frozen=True)
class SimulationResult:
    """Container holding the summary KPIs and output paths of a simulation run."""

    summary: SimulationSummary
    csv_path: str | None
    attack_log_path: str | None = None
    security_log_path: str | None = None
    reject_counts: dict[str, int] = field(default_factory=dict)


@dataclass
class _SecurityContext:
    """Holds per-run CA, vehicle identities, epoch key manager, and security logs."""

    ca: CertificateAuthority
    identities: dict[int, VehicleIdentity]
    key_manager: LeaderKeyManager
    leader_state: SecurityReceiverState
    epoch_length: float
    next_epoch_time: float
    follower_last_seq: dict[int, int] = field(default_factory=dict)
    logs: list[dict[str, object]] = field(default_factory=list)
    reject_counts: Counter[str] = field(default_factory=Counter)


def create_rng(seed: int) -> np.random.Generator:
    """Create the single deterministic NumPy Generator for the simulation."""
    return np.random.default_rng(seed)


def _init_security_context(config: AppConfig, rng: np.random.Generator) -> _SecurityContext:
    """Provision CA certificates, identities, and epoch key manager for a run."""
    ca = CertificateAuthority(cert_validity_s=config.security.cert_validity_s, rng=rng)
    valid_to = max(config.security.cert_validity_s, config.simulation.sim_duration + 1.0)
    identities = {
        vid: VehicleIdentity.create(vid, ca, valid_from=0.0, valid_to=valid_to, rng=rng)
        for vid in range(config.simulation.n_followers + 1)
    }
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    leader_state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=config.security.delta_T)
    epoch_len = float(config.security.epoch_length)
    return _SecurityContext(
        ca=ca,
        identities=identities,
        key_manager=km,
        leader_state=leader_state,
        epoch_length=epoch_len,
        next_epoch_time=epoch_len if epoch_len > 0.0 else float("inf"),
    )


def _broadcast_beacons(
    t: float,
    seq: int,
    platoon: Platoon,
    channel: V2XChannel,
    sec: _SecurityContext | None,
    rng: np.random.Generator,
) -> None:
    """Broadcast predecessor->follower beacons and (when secured) follower->leader sealed beacons."""
    n_followers = len(platoon.vehicles) - 1
    for sid in range(n_followers):
        st = platoon.vehicles[sid].state
        b = Beacon(sid, seq, t, st.position, st.speed, st.accel)
        if sec is not None:
            sig = sign_beacon(b, sec.identities[sid])
            payload = serialize_signed_beacon(b, sig, sec.identities[sid].cert)
        else:
            payload = b.to_bytes()
        channel.send(sid, sid + 1, t, payload)

    if sec is not None:
        for fid in range(1, n_followers + 1):
            st = platoon.vehicles[fid].state
            fb = Beacon(fid, seq, t, st.position, st.speed, st.accel)
            sig = sign_beacon(fb, sec.identities[fid])
            sealed = seal(
                fb,
                sig,
                sec.identities[fid].cert,
                sec.key_manager.public_key_bytes,
                sec.key_manager.current_epoch,
                rng=rng,
            )
            channel.send(fid, 0, t, serialize_sealed_beacon(sealed))


def _verify_follower_packet(
    pkt: Packet,
    now: float,
    sec: _SecurityContext,
    delta_T: float,
) -> tuple[bool, Beacon | None, RejectReason | None]:
    """Verify signed predecessor-to-follower beacon (sig, cert, freshness, seq)."""
    try:
        beacon, sig, cert = deserialize_signed_beacon(pkt.payload)
    except (ValueError, struct.error):
        return False, None, RejectReason.BAD_SIG

    age = now - beacon.timestamp
    if age < 0.0 or age > delta_T:
        return False, None, RejectReason.STALE
    prev_seq = sec.follower_last_seq.get(beacon.sender_id)
    if prev_seq is not None and beacon.seq <= prev_seq:
        return False, None, RejectReason.REPLAY_SEQ
    ok, reason = verify_beacon_sig_reason(beacon, sig, cert, sec.ca, now=now)
    if not ok:
        return False, None, reason
    sec.follower_last_seq[beacon.sender_id] = beacon.seq
    return True, beacon, None


def _process_received_packets(
    packets: list[Packet],
    now: float,
    latest: dict[int, Beacon | None],
    sec: _SecurityContext | None,
    delta_T: float,
) -> None:
    """Process delivered V2X packets, rejecting invalid beacons when security is on."""
    for pkt in packets:
        if sec is None:
            latest[pkt.receiver_id] = Beacon.from_bytes(pkt.payload)
            continue
        if pkt.receiver_id == 0:
            try:
                sealed = deserialize_sealed_beacon(pkt.payload)
                res = process_beacon(sealed, now=now, state=sec.leader_state)
                epoch, seq_val = sealed.epoch_id, (res.beacon.seq if res.beacon else -1)
                accepted, reason = res.accepted, res.reject_reason
            except (ValueError, struct.error):
                epoch, seq_val = -1, -1
                accepted, reason = False, RejectReason.DECRYPT_FAIL
            reason_str = reason.value if reason is not None else "NONE"
            sec.logs.append(
                {
                    "time": now,
                    "path": "leader_rx",
                    "sender_id": pkt.sender_id,
                    "receiver_id": 0,
                    "epoch": epoch,
                    "seq": seq_val,
                    "accepted": accepted,
                    "reject_reason": reason_str,
                }
            )
            if not accepted and reason is not None:
                sec.reject_counts[reason.value] += 1
        else:
            ok, beacon, reason = _verify_follower_packet(pkt, now, sec, delta_T)
            reason_str = reason.value if reason is not None else "NONE"
            sec.logs.append(
                {
                    "time": now,
                    "path": "follower_rx",
                    "sender_id": pkt.sender_id,
                    "receiver_id": pkt.receiver_id,
                    "epoch": sec.key_manager.current_epoch,
                    "seq": beacon.seq if beacon is not None else -1,
                    "accepted": ok,
                    "reject_reason": reason_str,
                }
            )
            if ok and beacon is not None:
                latest[pkt.receiver_id] = beacon
            elif reason is not None:
                sec.reject_counts[reason.value] += 1


def _record_row(
    t: float,
    states: list[VehicleState],
    cfg: AppConfig,
) -> tuple[dict[str, float], list[float], list[float]]:
    """Build one telemetry row and return per-follower gaps and spacing errors."""
    row: dict[str, float] = {"time": t, "pos_0": states[0].position, "speed_0": states[0].speed}
    gaps: list[float] = []
    errors: list[float] = []
    for i in range(1, len(states)):
        gap = states[i - 1].position - states[i].position - cfg.platoon.vehicle_length
        desired = cfg.platoon.desired_gap + cfg.platoon.time_headway * states[i].speed
        err = gap - desired
        row[f"pos_{i}"] = states[i].position
        row[f"speed_{i}"] = states[i].speed
        row[f"gap_{i}"] = gap
        row[f"spacing_error_{i}"] = err
        gaps.append(gap)
        errors.append(err)
    return row, gaps, errors


def _save_plots(
    df: pd.DataFrame,
    n_followers: int,
    out_dir: Path,
    prefix: str = "",
) -> None:
    """Render speed-vs-time and gap-vs-time PNG plots to ``out_dir``."""
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i in range(n_followers + 1):
        label = "Leader (0)" if i == 0 else f"Follower {i}"
        ax.plot(df["time"], df[f"speed_{i}"], label=label)
    ax.set(xlabel="Time (s)", ylabel="Speed (m/s)", title="Vehicle Speed vs Time")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / f"{prefix}speed_vs_time.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i in range(1, n_followers + 1):
        ax.plot(df["time"], df[f"gap_{i}"], label=f"Gap {i - 1}->{i}")
    ax.set(xlabel="Time (s)", ylabel="Inter-vehicle Gap (m)", title="Gap vs Time")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / f"{prefix}gap_vs_time.png", dpi=150)
    plt.close(fig)


def run_simulation(config: AppConfig) -> SimulationResult:
    """Execute a platoon simulation with optional attacks and cryptographic security."""
    rng = create_rng(config.simulation.seed)
    profile = config.network.profiles[config.network.active_profile]
    channel = V2XChannel(profile, rng)
    scheduler = AttackScheduler(
        config.attacks, rng, n_followers=config.simulation.n_followers
    )
    secured = config.modes.security_on
    if config.attacks.enabled:
        channel.set_hook(lambda pkt: scheduler.on_packet(pkt, secured=secured))

    sec = _init_security_context(config, rng) if secured else None
    platoon = Platoon(config.simulation.n_followers, config.platoon)
    dt = config.simulation.dt
    n_steps = int(round(config.simulation.sim_duration / dt))
    beacon_steps = max(1, int(round(config.simulation.beacon_period / dt)))
    latest: dict[int, Beacon | None] = {i: None for i in range(1, config.simulation.n_followers + 1)}
    rows, all_gaps, all_errors = [], [], []
    seq = 0

    for step_idx in range(n_steps + 1):
        t = round(step_idx * dt, 9)
        if sec is not None and t + 1e-12 >= sec.next_epoch_time:
            sec.key_manager.advance_epoch()
            sec.next_epoch_time += sec.epoch_length
        if step_idx % beacon_steps == 0:
            _broadcast_beacons(t, seq, platoon, channel, sec, rng)
            seq += 1
        _process_received_packets(
            channel.receive(t), t, latest, sec, config.security.delta_T
        )
        states = platoon.step(t, dt, latest, {})
        row, gaps, errors = _record_row(t, states, config)
        rows.append(row)
        all_gaps.extend(gaps)
        all_errors.extend(errors)

    df = pd.DataFrame(rows)
    out_dir = Path(config.output.results_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path: Path | None = None
    attack_log_path: Path | None = None
    security_log_path: Path | None = None
    sec_tag = "secured_" if secured else ""
    atk_tag = "attacked" if config.attacks.enabled else "baseline"
    if config.output.save_csv:
        csv_path = out_dir / f"{sec_tag}{atk_tag}.csv"
        df.to_csv(csv_path, index=False)
        attack_log_path = scheduler.export_log(out_dir / "attack_log.csv")
        security_log_path = out_dir / "security_log.csv"
        sec_cols = ["time", "path", "sender_id", "receiver_id", "epoch", "seq", "accepted", "reject_reason"]
        pd.DataFrame(sec.logs if sec is not None else [], columns=sec_cols).to_csv(
            security_log_path, index=False
        )
    if config.output.save_plots:
        _save_plots(df, config.simulation.n_followers, out_dir, prefix=f"{sec_tag}{atk_tag}_")

    err_arr = np.asarray(all_errors, dtype=float)
    pdr = channel.delivered_count / channel.sent_count if channel.sent_count else 1.0
    summary = SimulationSummary(
        min_inter_vehicle_gap=float(min(all_gaps)),
        collision_count=len(platoon.collisions),
        rms_spacing_error=float(np.sqrt(np.mean(err_arr**2))),
        max_spacing_error=float(np.max(np.abs(err_arr))),
        packet_delivery_ratio=pdr,
        ids_alert_count=0,
        fallback_ratio=0.0,
    )
    return SimulationResult(
        summary=summary,
        csv_path=str(csv_path) if csv_path else None,
        attack_log_path=str(attack_log_path) if attack_log_path else None,
        security_log_path=str(security_log_path) if security_log_path else None,
        reject_counts=dict(sec.reject_counts) if sec is not None else {},
    )


def _parse_args() -> argparse.Namespace:
    """Parse CLI arguments for simulation runs."""
    parser = argparse.ArgumentParser(description="Run secure-platoon simulation.")
    parser.add_argument("--config", default="config.yaml", help="Path to config YAML.")
    parser.add_argument("--attacks", choices=["on", "off"], default=None)
    parser.add_argument("--security", choices=["on", "off"], default=None)
    parser.add_argument("--seed", type=int, default=None)
    return parser.parse_args()


def main() -> None:
    """CLI entry point for running a single configured simulation."""
    args = _parse_args()
    cfg = load_config(args.config)
    if args.attacks is not None:
        cfg = replace(cfg, attacks=replace(cfg.attacks, enabled=(args.attacks == "on")))
    if args.security is not None:
        cfg = replace(cfg, modes=replace(cfg.modes, security_on=(args.security == "on")))
    if args.seed is not None:
        cfg = replace(cfg, simulation=replace(cfg.simulation, seed=args.seed))
    result = run_simulation(cfg)
    s = result.summary
    print(
        f"Collisions: {s.collision_count} | "
        f"Min gap: {s.min_inter_vehicle_gap:.3f} m | "
        f"Spacing-error RMS: {s.rms_spacing_error:.4f} m | "
        f"Rejects: {result.reject_counts}"
    )


if __name__ == "__main__":
    main()
