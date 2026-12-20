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
from src.ids import Alert, BeaconObservation, RuleBasedIDS, TrustManager
from src.metrics import (
    AttackWindow,
    SimulationSummary,
    compute_clean_fpr_per_min,
    compute_detection_table,
    compute_fallback_duty_cycle,
    compute_safety_metrics,
    compute_stability_recovery_details,
    extract_attack_windows,
)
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
    trust_log_path: str | None = None
    alerts_log_path: str | None = None
    detection_table_path: str | None = None
    reject_counts: dict[str, int] = field(default_factory=dict)
    controller_switches: int = 0
    alerts: tuple[Alert, ...] = ()
    stability_recovery_s: float | None = None
    stability_status: str = "no attacks"
    clean_fpr_per_min: float = 0.0


@dataclass
class _SecurityContext:
    """Holds per-run CA, vehicle identities, epoch key manager, and security logs."""

    ca: CertificateAuthority
    identities: dict[int, VehicleIdentity]
    key_manager: LeaderKeyManager
    leader_state: SecurityReceiverState
    follower_key_managers: dict[int, LeaderKeyManager]
    follower_states: dict[int, SecurityReceiverState]
    epoch_length: float
    next_epoch_time: float
    stolen_identities: dict[int, VehicleIdentity] = field(default_factory=dict)
    revoked_stolen_vehicles: set[int] = field(default_factory=set)
    logs: list[dict[str, object]] = field(default_factory=list)
    reject_counts: Counter[str] = field(default_factory=Counter)


def _get_insider_identity(
    sec: _SecurityContext,
    vehicle_id: int,
    use_stolen: bool,
    valid_to: float,
    seed: int,
) -> VehicleIdentity:
    """Return valid or stolen CA-signed identity for an insider-compromised vehicle."""
    if not use_stolen:
        return sec.identities[vehicle_id]
    if vehicle_id not in sec.stolen_identities:
        stolen_rng = np.random.default_rng(seed + 10007 + vehicle_id)
        sec.stolen_identities[vehicle_id] = VehicleIdentity.create(
            vehicle_id,
            sec.ca,
            valid_from=0.0,
            valid_to=valid_to,
            rng=stolen_rng,
        )
    return sec.stolen_identities[vehicle_id]


def create_rng(seed: int) -> np.random.Generator:
    """Create the single deterministic NumPy Generator for the simulation."""
    return np.random.default_rng(seed)


def _init_security_context(config: AppConfig, rng: np.random.Generator) -> _SecurityContext:
    """Provision CA certificates, identities, and per-receiver epoch key managers."""
    ca = CertificateAuthority(cert_validity_s=config.security.cert_validity_s, rng=rng)
    valid_to = max(config.security.cert_validity_s, config.simulation.sim_duration + 1.0)
    identities = {
        vid: VehicleIdentity.create(vid, ca, valid_from=0.0, valid_to=valid_to, rng=rng)
        for vid in range(config.simulation.n_followers + 1)
    }
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    leader_state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=config.security.delta_T)
    follower_kms = {
        fid: LeaderKeyManager(rng=rng, initial_epoch=0)
        for fid in range(1, config.simulation.n_followers + 1)
    }
    follower_states = {
        fid: SecurityReceiverState(ca=ca, key_manager=fkm, delta_T=config.security.delta_T)
        for fid, fkm in follower_kms.items()
    }
    epoch_len = float(config.security.epoch_length)
    return _SecurityContext(
        ca=ca,
        identities=identities,
        key_manager=km,
        leader_state=leader_state,
        follower_key_managers=follower_kms,
        follower_states=follower_states,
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
    scheduler: AttackScheduler | None = None,
) -> None:
    """Broadcast signed+sealed predecessor->follower and follower->leader beacons."""
    n_followers = len(platoon.vehicles) - 1
    for sid in range(n_followers):
        st = platoon.vehicles[sid].state
        b = Beacon(sid, seq, t, st.position, st.speed, st.accel)
        if sec is not None:
            if scheduler is not None:
                scheduler.record_plaintext(sid, t, b)
            sig = sign_beacon(b, sec.identities[sid])
            recv_km = sec.follower_key_managers[sid + 1]
            sealed = seal(
                b,
                sig,
                sec.identities[sid].cert,
                recv_km.public_key_bytes,
                recv_km.current_epoch,
                rng=rng,
            )
            payload = serialize_sealed_beacon(sealed)
        else:
            payload = b.to_bytes()
        channel.send(sid, sid + 1, t, payload)

    if sec is not None:
        for fid in range(1, n_followers + 1):
            st = platoon.vehicles[fid].state
            fb = Beacon(fid, seq, t, st.position, st.speed, st.accel)
            if scheduler is not None:
                scheduler.record_plaintext(fid, t, fb)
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
) -> tuple[bool, Beacon | None, RejectReason | None, int]:
    """Decrypt and verify sealed predecessor-to-follower beacon via ``process_beacon``."""
    del delta_T
    state = sec.follower_states.get(pkt.receiver_id)
    if state is None:
        return False, None, RejectReason.DECRYPT_FAIL, -1
    try:
        sealed = deserialize_sealed_beacon(pkt.payload)
        res = process_beacon(sealed, now=now, state=state)
        return res.accepted, res.beacon, res.reject_reason, sealed.epoch_id
    except (ValueError, struct.error):
        return False, None, RejectReason.DECRYPT_FAIL, -1


def _process_received_packets(
    packets: list[Packet],
    now: float,
    latest: dict[int, Beacon | None],
    sec: _SecurityContext | None,
    delta_T: float,
) -> list[BeaconObservation]:
    """Process delivered V2X packets and return follower-link IDS observations."""
    obs: list[BeaconObservation] = []
    for pkt in packets:
        if sec is None:
            b = Beacon.from_bytes(pkt.payload)
            latest[pkt.receiver_id] = b
            if pkt.receiver_id > 0:
                obs.append(BeaconObservation(pkt.sender_id, now, True, b, None))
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
            ok, beacon, reason, epoch = _verify_follower_packet(pkt, now, sec, delta_T)
            reason_str = reason.value if reason is not None else "NONE"
            sec.logs.append(
                {
                    "time": now,
                    "path": "follower_rx",
                    "sender_id": pkt.sender_id,
                    "receiver_id": pkt.receiver_id,
                    "epoch": epoch,
                    "seq": beacon.seq if beacon is not None else -1,
                    "accepted": ok,
                    "reject_reason": reason_str,
                }
            )
            obs.append(BeaconObservation(pkt.sender_id, now, ok, beacon, reason))
            if ok and beacon is not None:
                latest[pkt.receiver_id] = beacon
            elif reason is not None:
                sec.reject_counts[reason.value] += 1
    return obs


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


def _evaluate_ids_and_fallback(
    t: float,
    obs: list[BeaconObservation],
    platoon: Platoon,
    vehicle_length: float,
    ids: RuleBasedIDS | None,
    trust_mgr: TrustManager | None,
    fallback_enabled: bool,
    prev_fallback: dict[int, bool],
    trust_logs: list[dict[str, object]],
    all_alerts: list[Alert],
) -> tuple[dict[int, bool], int, int]:
    """Run IDS + trust transitions and return fallback map, alert count, switch count."""
    if ids is None or trust_mgr is None:
        return {fid: False for fid in prev_fallback}, 0, 0
    radar_gaps = {
        i: platoon.vehicles[i - 1].state.position - platoon.vehicles[i].state.position - vehicle_length
        for i in range(1, len(platoon.vehicles))
    }
    alerts = ids.step(t, obs, radar_gaps)
    all_alerts.extend(alerts)
    for tr in trust_mgr.update(t, alerts):
        trust_logs.append(
            {
                "time": tr.time,
                "event_type": "trust_change",
                "vehicle_id": tr.vehicle_id,
                "from_state": tr.from_state.value,
                "to_state": tr.to_state.value,
                "controller_before": "",
                "controller_after": "",
                "reason": tr.reason,
            }
        )
    switches = 0
    next_fb: dict[int, bool] = {}
    for fid in range(1, len(platoon.vehicles)):
        fb = fallback_enabled and trust_mgr.is_fallback_required(fid)
        next_fb[fid] = fb
        if fb != prev_fallback[fid]:
            switches += 1
            pred_state = trust_mgr.states[fid - 1].value
            trust_logs.append(
                {
                    "time": t,
                    "event_type": "controller_switch",
                    "vehicle_id": fid,
                    "from_state": pred_state,
                    "to_state": pred_state,
                    "controller_before": "acc" if prev_fallback[fid] else "cacc",
                    "controller_after": "acc" if fb else "cacc",
                    "reason": "predecessor_untrusted" if fb else "predecessor_recovered",
                }
            )
    return next_fb, len(alerts), switches


def run_simulation(config: AppConfig) -> SimulationResult:
    """Execute a platoon simulation with optional attacks, security, IDS, and fallback."""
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
    if sec is not None and config.attacks.enabled:
        valid_to = max(config.security.cert_validity_s, config.simulation.sim_duration + 1.0)
        seed_val = config.simulation.seed

        def _insider_sign(b: Beacon, use_stolen: bool) -> bytes:
            ident = _get_insider_identity(sec, b.sender_id, use_stolen, valid_to, seed_val)
            return serialize_signed_beacon(b, sign_beacon(b, ident), ident.cert)

        def _insider_seal(b: Beacon, receiver_id: int, use_stolen: bool) -> bytes:
            ident = _get_insider_identity(sec, b.sender_id, use_stolen, valid_to, seed_val)
            recv_km = sec.key_manager if receiver_id == 0 else sec.follower_key_managers[receiver_id]
            sealed_b = seal(
                b,
                sign_beacon(b, ident),
                ident.cert,
                recv_km.public_key_bytes,
                recv_km.current_epoch,
                rng=rng,
            )
            return serialize_sealed_beacon(sealed_b)

        def _revoke_stolen(vid: int, _t: float) -> None:
            if vid not in sec.revoked_stolen_vehicles:
                ident = _get_insider_identity(sec, vid, True, valid_to, seed_val)
                sec.ca.revoke(ident.cert.serial)
                sec.revoked_stolen_vehicles.add(vid)

        scheduler.set_insider_handlers(_insider_sign, _insider_seal, _revoke_stolen)
    n_followers = config.simulation.n_followers
    ids = (
        RuleBasedIDS(
            config.ids,
            vehicle_length=config.platoon.vehicle_length,
            beacon_period=config.simulation.beacon_period,
            n_followers=n_followers,
            monitored_vehicles=tuple(range(n_followers)),
        )
        if config.modes.ids_on
        else None
    )
    trust_mgr = (
        TrustManager(config.ids, vehicle_ids=tuple(range(n_followers)), n_followers=n_followers)
        if config.modes.ids_on
        else None
    )

    platoon = Platoon(n_followers, config.platoon)
    dt = config.simulation.dt
    n_steps = int(round(config.simulation.sim_duration / dt))
    beacon_steps = max(1, int(round(config.simulation.beacon_period / dt)))
    latest: dict[int, Beacon | None] = {i: None for i in range(1, n_followers + 1)}
    prev_fb: dict[int, bool] = {i: False for i in range(1, n_followers + 1)}
    rows, all_gaps, all_errors, trust_logs = [], [], [], []
    all_alerts: list[Alert] = []
    seq, total_alerts, total_switches, fb_steps = 0, 0, 0, 0
    fb_steps_by_follower: dict[int, int] = {i: 0 for i in range(1, n_followers + 1)}

    for step_idx in range(n_steps + 1):
        t = round(step_idx * dt, 9)
        if sec is not None and t + 1e-12 >= sec.next_epoch_time:
            sec.key_manager.advance_epoch()
            for fkm in sec.follower_key_managers.values():
                fkm.advance_epoch()
            sec.next_epoch_time += sec.epoch_length
        if step_idx % beacon_steps == 0:
            _broadcast_beacons(t, seq, platoon, channel, sec, rng, scheduler=scheduler)
            seq += 1
        obs = _process_received_packets(
            channel.receive(t), t, latest, sec, config.security.delta_T
        )
        prev_fb, step_alerts, step_switches = _evaluate_ids_and_fallback(
            t,
            obs,
            platoon,
            config.platoon.vehicle_length,
            ids,
            trust_mgr,
            config.modes.fallback_on,
            prev_fb,
            trust_logs,
            all_alerts,
        )
        total_alerts += step_alerts
        total_switches += step_switches
        fb_steps += sum(1 for v in prev_fb.values() if v)
        for fid, is_fb in prev_fb.items():
            if is_fb:
                fb_steps_by_follower[fid] += 1

        states = platoon.step(t, dt, latest, prev_fb)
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
    trust_log_path: Path | None = None
    alerts_log_path: Path | None = None
    detection_table_path: Path | None = None
    sec_tag = "secured_" if secured else ""
    atk_tag = "attacked" if config.attacks.enabled else "baseline"
    windows = [
        AttackWindow(e.target_vehicle_id, e.attack_type, e.start_time, e.end_time)
        for e in scheduler.schedule
    ]
    rec_res = compute_stability_recovery_details(
        df,
        windows,
        error_threshold=config.simulation.stability_error_threshold,
        hold_duration_s=config.simulation.stability_hold_s,
    )
    if config.output.save_csv:
        csv_path = out_dir / f"{sec_tag}{atk_tag}.csv"
        df.to_csv(csv_path, index=False)
        attack_log_path = scheduler.export_log(out_dir / "attack_log.csv")
        if Path(attack_log_path).exists():
            windows = extract_attack_windows(attack_log_path)
            rec_res = compute_stability_recovery_details(
                df,
                windows,
                error_threshold=config.simulation.stability_error_threshold,
                hold_duration_s=config.simulation.stability_hold_s,
            )
        security_log_path = out_dir / "security_log.csv"
        sec_cols = ["time", "path", "sender_id", "receiver_id", "epoch", "seq", "accepted", "reject_reason"]
        pd.DataFrame(sec.logs if sec is not None else [], columns=sec_cols).to_csv(
            security_log_path, index=False
        )
        trust_log_path = out_dir / "trust_log.csv"
        trust_cols = [
            "time", "event_type", "vehicle_id", "from_state", "to_state",
            "controller_before", "controller_after", "reason",
        ]
        pd.DataFrame(trust_logs, columns=trust_cols).to_csv(trust_log_path, index=False)
        alerts_log_path = out_dir / "alerts_log.csv"
        alert_cols = ["time", "vehicle_id", "rule_name", "severity"]
        alert_rows = [
            {"time": a.time, "vehicle_id": a.vehicle_id, "rule_name": a.rule_name, "severity": a.severity}
            for a in all_alerts
        ]
        pd.DataFrame(alert_rows, columns=alert_cols).to_csv(alerts_log_path, index=False)
        detection_table_path = out_dir / "detection_table.csv"
        det_df = compute_detection_table(
            all_alerts,
            windows,
            times=df["time"].tolist(),
            n_vehicles=n_followers,
            duration_s=config.simulation.sim_duration,
        )
        det_df.to_csv(detection_table_path, index=False)
    if config.output.save_plots:
        _save_plots(df, n_followers, out_dir, prefix=f"{sec_tag}{atk_tag}_")

    err_arr = np.asarray(all_errors, dtype=float)
    pdr = channel.delivered_count / channel.sent_count if channel.sent_count else 1.0
    total_foll_steps = max(1, (n_steps + 1) * n_followers)
    safety = compute_safety_metrics(
        df,
        windows,
        desired_gap=config.platoon.desired_gap,
        time_headway=config.platoon.time_headway,
    )
    overall_fb_pct, per_foll_fb_pct = compute_fallback_duty_cycle(
        fb_steps_by_follower, n_steps + 1, n_followers
    )
    clean_fp_rate = (
        compute_clean_fpr_per_min(all_alerts, config.simulation.sim_duration)
        if not config.attacks.enabled
        else 0.0
    )
    summary = SimulationSummary(
        min_inter_vehicle_gap=safety.min_gap_confounded_m,
        collision_count=len(platoon.collisions),
        rms_spacing_error=float(np.sqrt(np.mean(err_arr**2))),
        max_spacing_error=safety.worst_spacing_error,
        packet_delivery_ratio=pdr,
        ids_alert_count=total_alerts,
        fallback_ratio=fb_steps / total_foll_steps,
        worst_spacing_error=safety.worst_spacing_error,
        min_time_headway_s=safety.min_time_headway_s,
        attack_window_min_gap_m=safety.attack_window_min_gap_m,
        fallback_duty_cycle_pct=overall_fb_pct,
        per_follower_fallback_pct=per_foll_fb_pct,
    )
    return SimulationResult(
        summary=summary,
        csv_path=str(csv_path) if csv_path else None,
        attack_log_path=str(attack_log_path) if attack_log_path else None,
        security_log_path=str(security_log_path) if security_log_path else None,
        trust_log_path=str(trust_log_path) if trust_log_path else None,
        alerts_log_path=str(alerts_log_path) if alerts_log_path else None,
        detection_table_path=str(detection_table_path) if detection_table_path else None,
        reject_counts=dict(sec.reject_counts) if sec is not None else {},
        controller_switches=total_switches,
        alerts=tuple(all_alerts),
        stability_recovery_s=rec_res.mean_recovery_s,
        stability_status=rec_res.status,
        clean_fpr_per_min=clean_fp_rate,
    )


_CONFIG_PRESETS: dict[str, tuple[bool, bool, bool]] = {
    "none": (False, False, False),
    "crypto": (True, False, False),
    "crypto_ids": (True, True, False),
    "full": (True, True, True),
}


def apply_config_preset(cfg: AppConfig, preset: str) -> AppConfig:
    """Apply ``none``/``crypto``/``crypto_ids``/``full`` mode flags to ``cfg``."""
    sec_on, ids_on, fb_on = _CONFIG_PRESETS[preset]
    return replace(
        cfg,
        modes=replace(cfg.modes, security_on=sec_on, ids_on=ids_on, fallback_on=fb_on),
    )


def _parse_args() -> argparse.Namespace:
    """Parse CLI arguments for simulation runs."""
    parser = argparse.ArgumentParser(description="Run secure-platoon simulation.")
    parser.add_argument("--config-file", default="config.yaml", help="Path to config YAML.")
    parser.add_argument("--config", choices=["none", "crypto", "crypto_ids", "full"], default=None)
    parser.add_argument("--attacks", choices=["on", "off"], default=None)
    parser.add_argument(
        "--attack-type",
        choices=["hybrid", "dos", "deception", "replay", "insider", "stolen_credential"],
        default=None,
    )
    parser.add_argument("--stolen-credential", choices=["on", "off"], default=None)
    parser.add_argument("--security", choices=["on", "off"], default=None)
    parser.add_argument("--ids", choices=["on", "off"], default=None)
    parser.add_argument("--fallback", choices=["on", "off"], default=None)
    parser.add_argument("--seed", type=int, default=None)
    return parser.parse_args()


def main() -> None:
    """CLI entry point for running a single configured simulation."""
    args = _parse_args()
    cfg = load_config(args.config_file)
    if args.config is not None:
        cfg = apply_config_preset(cfg, args.config)
    if args.attacks is not None:
        cfg = replace(cfg, attacks=replace(cfg.attacks, enabled=(args.attacks == "on")))
    if args.attack_type is not None:
        cfg = replace(cfg, attacks=replace(cfg.attacks, attack_type=args.attack_type))
    if args.stolen_credential is not None:
        cfg = replace(cfg, attacks=replace(cfg.attacks, stolen_credential=(args.stolen_credential == "on")))
    if args.security is not None:
        cfg = replace(cfg, modes=replace(cfg.modes, security_on=(args.security == "on")))
    if args.ids is not None:
        cfg = replace(cfg, modes=replace(cfg.modes, ids_on=(args.ids == "on")))
    if args.fallback is not None:
        cfg = replace(cfg, modes=replace(cfg.modes, fallback_on=(args.fallback == "on")))
    if args.seed is not None:
        cfg = replace(cfg, simulation=replace(cfg.simulation, seed=args.seed))
    result = run_simulation(cfg)
    s = result.summary
    thw_str = f"{s.min_time_headway_s:.2f} s" if np.isfinite(s.min_time_headway_s) else "N/A"
    atk_gap_str = f"{s.attack_window_min_gap_m:.2f} m" if np.isfinite(s.attack_window_min_gap_m) else "N/A"
    rec_str = f"{result.stability_recovery_s:.2f} s ({result.stability_status})" if result.stability_recovery_s is not None else result.stability_status
    print(
        f"Collisions: {s.collision_count} | "
        f"Worst spacing err: {s.worst_spacing_error:.2f} m | "
        f"Min THW (>2 m/s): {thw_str} | "
        f"Atk-win min gap: {atk_gap_str} | "
        f"Spacing RMS: {s.rms_spacing_error:.3f} m | "
        f"ACC duty: {s.fallback_duty_cycle_pct:.1f}% | "
        f"Stability: {rec_str} | "
        f"Switches: {result.controller_switches} | "
        f"Rejects: {result.reject_counts}"
    )


if __name__ == "__main__":
    main()
