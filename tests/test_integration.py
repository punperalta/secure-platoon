"""Integration tests verifying secured V2X filtering before platoon controllers."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.attacks import AttackScheduler
from src.beacon import Beacon
from src.config import load_config
from src.network import V2XChannel
from src.platoon import Platoon
from src.security import (
    CertificateAuthority,
    LeaderKeyManager,
    RejectReason,
    SecurityReceiverState,
    VehicleIdentity,
    deserialize_sealed_beacon,
    open as open_sealed_beacon,
    process_beacon,
    seal,
    sign_beacon,
)
import src.simulate as sim_mod


def test_tampered_beacons_never_reach_controller(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With security_on=True, deception-tampered beacons are rejected before CACC."""
    observed: list[tuple[float, int, Beacon]] = []
    orig_step = Platoon.step

    def spy_step(
        self: Platoon,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ):
        for fid, b in received_beacons.items():
            if b is not None:
                observed.append((t, fid, b))
        return orig_step(self, t, dt, received_beacons, use_fallback)

    monkeypatch.setattr(Platoon, "step", spy_step)

    base = load_config("config.yaml")
    cfg = replace(
        base,
        simulation=replace(base.simulation, sim_duration=30.0),
        attacks=replace(
            base.attacks,
            enabled=True,
            attack_type="deception",
            start_time=5.0,
            end_time=25.0,
            num_events=6,
            bias_accel=50.0,
        ),
        modes=replace(base.modes, security_on=True, ids_on=False, fallback_on=False),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )

    res = sim_mod.run_simulation(cfg)
    assert res.reject_counts.get(RejectReason.DECRYPT_FAIL.value, 0) > 0
    sec_df = pd.read_csv(res.security_log_path)
    f2f_rej = sec_df[(sec_df["path"] == "follower_rx") & (sec_df["accepted"] == False)]  # noqa: E712
    assert (f2f_rej["reject_reason"] == RejectReason.DECRYPT_FAIL.value).any()

    for _, _, beacon in observed:
        assert cfg.platoon.min_accel <= beacon.accel <= cfg.platoon.max_accel


def test_f2f_beacons_are_encrypted_and_epoch_ratcheted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify F2F CACC beacons are SLv1-encrypted per recipient and reject wrong-epoch keys."""
    f2f_payloads: list[tuple[int, int, bytes]] = []
    orig_send = V2XChannel.send

    def spy_send(
        self: V2XChannel,
        sender_id: int,
        receiver_id: int,
        send_time: float,
        payload: bytes,
    ) -> bool:
        if receiver_id > 0:
            f2f_payloads.append((sender_id, receiver_id, payload))
        return orig_send(self, sender_id, receiver_id, send_time, payload)

    monkeypatch.setattr(V2XChannel, "send", spy_send)

    base = load_config("config.yaml")
    cfg = replace(
        sim_mod.apply_config_preset(base, "full"),
        simulation=replace(base.simulation, sim_duration=25.0, seed=42),
        security=replace(base.security, epoch_length=10),
        attacks=replace(base.attacks, enabled=False),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )
    res = sim_mod.run_simulation(cfg)
    assert res.summary.collision_count == 0
    assert len(f2f_payloads) > 0
    assert all(p.startswith(b"SLv1:") for _, _, p in f2f_payloads)

    # Confirm F2F sealed packets cannot be opened by an unrelated receiver key
    wrong_km = LeaderKeyManager(rng=np.random.default_rng(999), initial_epoch=0)
    sample_sealed = deserialize_sealed_beacon(f2f_payloads[0][2])
    assert open_sealed_beacon(sample_sealed, wrong_km).ok is False

    # Confirm epoch ratchets across follower_rx links as well
    sec_df = pd.read_csv(res.security_log_path)
    f2f_df = sec_df[sec_df["path"] == "follower_rx"]
    assert f2f_df["epoch"].max() >= 2
    assert (f2f_df["accepted"] == True).all()  # noqa: E712


def test_replayed_beacons_never_reach_controller(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With security_on=True, replayed beacons are rejected and never reverse seq."""
    observed_seqs: dict[int, list[int]] = {}
    orig_step = Platoon.step

    def spy_step(
        self: Platoon,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ):
        for fid, b in received_beacons.items():
            if b is not None:
                observed_seqs.setdefault(fid, []).append(b.seq)
        return orig_step(self, t, dt, received_beacons, use_fallback)

    monkeypatch.setattr(Platoon, "step", spy_step)

    base = load_config("config.yaml")
    cfg = replace(
        base,
        simulation=replace(base.simulation, sim_duration=45.0),
        security=replace(base.security, epoch_length=10),
        attacks=replace(
            base.attacks,
            enabled=True,
            attack_type="replay",
            start_time=5.0,
            end_time=40.0,
            num_events=6,
            replay_delay_s=2.0,
        ),
        modes=replace(base.modes, security_on=True, ids_on=False, fallback_on=False),
        output=replace(base.output, results_dir=str(tmp_path), save_csv=True, save_plots=False),
    )

    res = sim_mod.run_simulation(cfg)
    assert res.security_log_path is not None
    sec_df = pd.read_csv(res.security_log_path)
    assert sec_df["epoch"].max() >= 3
    stale_or_replay = (
        res.reject_counts.get(RejectReason.STALE.value, 0)
        + res.reject_counts.get(RejectReason.REPLAY_SEQ.value, 0)
    )
    assert stale_or_replay > 0

    for seqs in observed_seqs.values():
        assert seqs == sorted(seqs)


def test_fallback_switches_and_recovers_and_respects_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IDS+fallback switches CACC -> ACC under attack, recovers, and respects flags."""
    observed_modes: list[tuple[float, dict[int, bool]]] = []
    orig_step = Platoon.step

    def spy_step(
        self: Platoon,
        t: float,
        dt: float,
        received_beacons: dict[int, Beacon | None],
        use_fallback: dict[int, bool],
    ):
        observed_modes.append((t, dict(use_fallback)))
        return orig_step(self, t, dt, received_beacons, use_fallback)

    monkeypatch.setattr(Platoon, "step", spy_step)

    base = load_config("config.yaml")
    atk_cfg = replace(
        base.attacks,
        enabled=True,
        attack_type="deception",
        start_time=5.0,
        end_time=10.0,
        num_events=4,
    )
    # 1) ids_on=True, fallback_on=True -> switches to ACC and recovers to CACC
    cfg_both = replace(
        base,
        simulation=replace(base.simulation, sim_duration=20.0),
        attacks=atk_cfg,
        modes=replace(base.modes, security_on=True, ids_on=True, fallback_on=True),
        output=replace(base.output, results_dir=str(tmp_path / "both"), save_csv=True, save_plots=False),
    )
    res_both = sim_mod.run_simulation(cfg_both)
    assert res_both.controller_switches >= 2
    assert res_both.summary.fallback_ratio > 0.0
    assert any(any(m.values()) for _, m in observed_modes)
    # After recovery window (last second of 20 s run), controllers have switched back to CACC
    assert not any(any(m.values()) for t_s, m in observed_modes if t_s >= 18.0)

    trust_df = pd.read_csv(res_both.trust_log_path)
    assert "cacc" in set(trust_df["controller_before"])
    assert "acc" in set(trust_df["controller_after"])
    assert "cacc" in set(trust_df["controller_after"])

    # 2) ids_on=True, fallback_on=False -> trust logs transitions, zero controller switches
    observed_modes.clear()
    cfg_no_fb = replace(
        cfg_both,
        modes=replace(base.modes, security_on=True, ids_on=True, fallback_on=False),
        output=replace(base.output, results_dir=str(tmp_path / "no_fb"), save_csv=True, save_plots=False),
    )
    res_no_fb = sim_mod.run_simulation(cfg_no_fb)
    assert res_no_fb.summary.ids_alert_count > 0
    assert res_no_fb.controller_switches == 0
    assert res_no_fb.summary.fallback_ratio == 0.0
    trust_no_fb = pd.read_csv(res_no_fb.trust_log_path)
    assert (trust_no_fb["event_type"] == "trust_change").any()
    assert not (trust_no_fb["event_type"] == "controller_switch").any()

    # 3) ids_on=False, fallback_on=True -> zero IDS alerts and zero switches
    cfg_no_ids = replace(
        cfg_both,
        modes=replace(base.modes, security_on=True, ids_on=False, fallback_on=True),
        output=replace(base.output, results_dir=str(tmp_path / "no_ids"), save_csv=True, save_plots=False),
    )
    res_no_ids = sim_mod.run_simulation(cfg_no_ids)
    assert res_no_ids.summary.ids_alert_count == 0
    assert res_no_ids.controller_switches == 0


def test_insider_beacon_passes_process_beacon_and_ids_detects_while_clean_has_zero_alerts(
    tmp_path: Path,
) -> None:
    """Insider falsified beacons pass process_beacon; crypto-only misses them; IDS+fallback mitigates."""
    # 1. Direct process_beacon check: valid credentials + falsified insider kinematics pass crypto
    rng = np.random.default_rng(42)
    ca = CertificateAuthority(cert_validity_s=300.0, rng=rng)
    ident = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=300.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15)

    base = load_config("config.yaml")
    sched = AttackScheduler(replace(base.attacks, enabled=True, attack_type="insider"), rng, n_followers=5)
    true_beacon = Beacon(sender_id=1, seq=1, timestamp=10.0, position=200.0, speed=20.0, accel=0.0)
    falsified = sched.tamper_insider_beacon(true_beacon)
    assert falsified.position != true_beacon.position
    assert falsified.accel != true_beacon.accel

    sig = sign_beacon(falsified, ident)
    sealed = seal(falsified, sig, ident.cert, km.public_key_bytes, km.current_epoch, rng=rng)
    proc_res = process_beacon(sealed, now=10.02, state=state)
    assert proc_res.accepted is True
    assert proc_res.reject_reason is None
    assert proc_res.beacon == falsified

    # 2. End-to-end comparison: crypto vs crypto_ids vs full under insider attack
    insider_atk = replace(
        base.attacks,
        enabled=True,
        attack_type="insider",
        start_time=5.0,
        end_time=20.0,
        num_events=4,
        min_duration_s=3.0,
        max_duration_s=5.0,
        insider_bias_accel=4.0,
        insider_bias_speed=-3.0,
        insider_bias_position=3.5,
    )
    cfg_crypto = replace(
        sim_mod.apply_config_preset(base, "crypto"),
        simulation=replace(base.simulation, sim_duration=25.0, seed=42),
        attacks=insider_atk,
        output=replace(base.output, results_dir=str(tmp_path / "crypto"), save_csv=True, save_plots=False),
    )
    res_crypto = sim_mod.run_simulation(cfg_crypto)
    assert res_crypto.reject_counts == {}
    assert res_crypto.summary.ids_alert_count == 0
    atk_df = pd.read_csv(res_crypto.attack_log_path)
    assert set(atk_df["type"]) == {"insider"}

    cfg_ids = replace(
        sim_mod.apply_config_preset(base, "crypto_ids"),
        simulation=replace(base.simulation, sim_duration=25.0, seed=42),
        attacks=insider_atk,
        output=replace(base.output, results_dir=str(tmp_path / "crypto_ids"), save_csv=True, save_plots=False),
    )
    res_ids = sim_mod.run_simulation(cfg_ids)
    alerts_df = pd.read_csv(res_ids.alerts_log_path)
    assert "physical_plausibility" in set(alerts_df["rule_name"])
    assert "cross_check" in set(alerts_df["rule_name"])
    det_df = pd.read_csv(res_ids.detection_table_path).set_index("attack_type")
    assert det_df.loc["insider", "tpr"] == pytest.approx(1.0)

    cfg_full = replace(
        sim_mod.apply_config_preset(base, "full"),
        simulation=replace(base.simulation, sim_duration=25.0, seed=42),
        attacks=insider_atk,
        output=replace(base.output, results_dir=str(tmp_path / "full"), save_csv=True, save_plots=False),
    )
    res_full = sim_mod.run_simulation(cfg_full)
    assert res_full.controller_switches > 0
    assert res_full.summary.fallback_duty_cycle_pct > 0.0
    assert res_full.summary.worst_spacing_error < res_crypto.summary.worst_spacing_error

    # 3. Clean run still produces zero IDS alerts
    cfg_clean = replace(
        sim_mod.apply_config_preset(base, "full"),
        simulation=replace(base.simulation, sim_duration=25.0, seed=42),
        attacks=replace(insider_atk, enabled=False),
        output=replace(base.output, results_dir=str(tmp_path / "clean"), save_csv=True, save_plots=False),
    )
    res_clean = sim_mod.run_simulation(cfg_clean)
    assert res_clean.summary.ids_alert_count == 0
    assert res_clean.clean_fpr_per_min == pytest.approx(0.0)


def test_stolen_credential_revoked_after_delay(tmp_path: Path) -> None:
    """Stolen credential passes before revocation_delay_s and fails with REVOKED afterward."""
    base = load_config("config.yaml")
    cfg = replace(
        sim_mod.apply_config_preset(base, "full"),
        simulation=replace(base.simulation, sim_duration=22.0, seed=42),
        attacks=replace(
            base.attacks,
            enabled=True,
            attack_type="stolen_credential",
            start_time=5.0,
            end_time=15.0,
            num_events=1,
            min_duration_s=5.0,
            max_duration_s=5.0,
            revocation_delay_s=1.5,
        ),
        output=replace(base.output, results_dir=str(tmp_path / "stolen"), save_csv=True, save_plots=False),
    )
    res = sim_mod.run_simulation(cfg)
    assert res.reject_counts.get(RejectReason.REVOKED.value, 0) > 0

    atk_df = pd.read_csv(res.attack_log_path)
    win_start = float(atk_df["start"].iloc[0])
    win_end = float(atk_df["end"].iloc[0])
    target_vid = int(atk_df["vehicle"].iloc[0])

    sec_df = pd.read_csv(res.security_log_path)
    target_pkts = sec_df[sec_df["sender_id"] == target_vid]
    # Before revocation delay expires, stolen-cert packets are accepted
    pre_rev = target_pkts[(target_pkts["time"] >= win_start) & (target_pkts["time"] < win_start + 1.4)]
    assert not pre_rev.empty
    assert (pre_rev["accepted"] == True).all()  # noqa: E712

    # After revocation delay expires inside window, stolen-cert packets fail with REVOKED
    post_rev = target_pkts[(target_pkts["time"] >= win_start + 1.6) & (target_pkts["time"] <= win_end)]
    assert not post_rev.empty
    assert (post_rev["reject_reason"] == RejectReason.REVOKED.value).any()

    # After attack window ends, legitimate vehicle's own unrevoked cert resumes cleanly
    after_win = target_pkts[target_pkts["time"] > win_end + 0.2]
    assert not after_win.empty
    assert (after_win["accepted"] == True).all()  # noqa: E712
