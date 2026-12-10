"""Unit tests for Step 4a: 6-rule IDS engine (positive & negative per rule)."""

from __future__ import annotations

from src.beacon import Beacon
from src.config import load_config
from src.ids import Alert, BeaconObservation, RuleBasedIDS, TrustManager, TrustState
from src.security import RejectReason


def _make_ids(monitored: tuple[int, ...] = (0, 1)) -> RuleBasedIDS:
    """Create a RuleBasedIDS instance from ``config.yaml`` defaults."""
    cfg = load_config("config.yaml")
    return RuleBasedIDS(
        cfg.ids,
        vehicle_length=cfg.platoon.vehicle_length,
        beacon_period=cfg.simulation.beacon_period,
        n_followers=cfg.simulation.n_followers,
        monitored_vehicles=monitored,
    )


def test_rule1_crypto_reject_fires() -> None:
    """Rule 1 fires on BAD_SIG, BAD_CERT, or REVOKED verification outcomes."""
    for reason in (RejectReason.BAD_SIG, RejectReason.BAD_CERT, RejectReason.REVOKED):
        ids = _make_ids()
        obs = [BeaconObservation(sender_id=1, arrival_time=0.1, accepted=False, reject_reason=reason)]
        alerts = ids.step(0.1, obs, radar_gaps={1: 26.0})
        assert any(a.rule_name == "crypto_reject" and a.vehicle_id == 1 for a in alerts)


def test_rule2_replay_fires() -> None:
    """Rule 2 fires on STALE or REPLAY_SEQ verification outcomes."""
    for reason in (RejectReason.STALE, RejectReason.REPLAY_SEQ):
        ids = _make_ids()
        obs = [BeaconObservation(sender_id=0, arrival_time=0.2, accepted=False, reject_reason=reason)]
        alerts = ids.step(0.2, obs, radar_gaps={1: 26.0})
        assert any(a.rule_name == "replay" and a.vehicle_id == 0 for a in alerts)


def test_rule3_physical_plausibility_fires() -> None:
    """Rule 3 fires on implausible implied accel and implausible position jump."""
    ids = _make_ids(monitored=(0,))
    b0 = Beacon(sender_id=0, seq=1, timestamp=0.1, position=100.0, speed=20.0, accel=0.0)
    assert ids.step(0.1, [BeaconObservation(0, 0.1, True, b0)], radar_gaps={}) == []

    # Speed jump of +10 m/s in 0.1 s -> 100 m/s^2 >> max_implied_accel (5.5)
    b_accel = Beacon(sender_id=0, seq=2, timestamp=0.2, position=102.0, speed=30.0, accel=0.0)
    alerts_a = ids.step(0.2, [BeaconObservation(0, 0.2, True, b_accel)], radar_gaps={})
    assert any(a.rule_name == "physical_plausibility" and a.vehicle_id == 0 for a in alerts_a)

    # Reset and test teleport position jump (+25 m in 0.1 s at 20 m/s)
    ids2 = _make_ids(monitored=(0,))
    ids2.step(0.1, [BeaconObservation(0, 0.1, True, b0)], radar_gaps={})
    b_pos = Beacon(sender_id=0, seq=2, timestamp=0.2, position=125.0, speed=20.0, accel=0.0)
    alerts_p = ids2.step(0.2, [BeaconObservation(0, 0.2, True, b_pos)], radar_gaps={})
    assert any(a.rule_name == "physical_plausibility" and a.vehicle_id == 0 for a in alerts_p)


def test_rule4_cross_check_fires() -> None:
    """Rule 4 fires when beacon-derived gap disagrees with on-board radar gap."""
    ids = _make_ids()
    b0 = Beacon(sender_id=0, seq=1, timestamp=0.1, position=130.5, speed=20.0, accel=0.0)
    b1 = Beacon(sender_id=1, seq=1, timestamp=0.1, position=100.0, speed=20.0, accel=0.0)
    # Reported gap = 130.5 - 100.0 - 4.5 = 26.0 m; radar measures 18.0 m (8.0 m diff > 2.0)
    alerts = ids.step(
        0.1,
        [BeaconObservation(0, 0.1, True, b0), BeaconObservation(1, 0.1, True, b1)],
        radar_gaps={1: 18.0},
    )
    assert any(a.rule_name == "cross_check" for a in alerts)


def test_rule5_silence_fires() -> None:
    """Rule 5 fires when no valid beacon arrives for > silence_periods * beacon_period."""
    ids = _make_ids()
    b0 = Beacon(sender_id=0, seq=0, timestamp=0.0, position=130.5, speed=20.0, accel=0.0)
    b1 = Beacon(sender_id=1, seq=0, timestamp=0.0, position=100.0, speed=20.0, accel=0.0)
    ids.step(0.0, [BeaconObservation(0, 0.0, True, b0), BeaconObservation(1, 0.0, True, b1)], {1: 26.0})

    # Vehicle 0 stops sending while vehicle 1 keeps sending through t = 0.40 s (> 3 * 0.1 s)
    fired = []
    for k in range(1, 5):
        t = k * 0.1
        b1_k = Beacon(1, k, t, 100.0 + 20.0 * t, 20.0, 0.0)
        fired.extend(ids.step(t, [BeaconObservation(1, t, True, b1_k)], {1: 26.0}))
    assert any(a.rule_name == "silence" and a.vehicle_id == 0 for a in fired)


def test_rule6_rate_anomaly_fires() -> None:
    """Rule 6 fires when a sender transmits more than max_beacons_in_window."""
    ids = _make_ids()
    # Send 20 beacons inside 0.2 s (> 15 in 1.0 s window)
    obs = [
        BeaconObservation(
            sender_id=0,
            arrival_time=0.01 * i,
            accepted=True,
            beacon=Beacon(0, i, 0.01 * i, 130.5 + 0.2 * i, 20.0, 0.0),
        )
        for i in range(20)
    ]
    alerts = ids.step(0.2, obs, radar_gaps={})
    assert any(a.rule_name == "rate_anomaly" and a.vehicle_id == 0 for a in alerts)


def test_normal_data_emits_no_alerts() -> None:
    """Clean, physically consistent beacons at normal rate trigger zero alerts."""
    ids = _make_ids()
    all_alerts = []
    for k in range(30):
        t = round(k * 0.1, 2)
        b0 = Beacon(0, k, t, 130.5 + 20.0 * t, 20.0, 0.0)
        b1 = Beacon(1, k, t, 100.0 + 20.0 * t, 20.0, 0.0)
        alerts = ids.step(
            t,
            [
                BeaconObservation(0, t + 0.002, True, b0),
                BeaconObservation(1, t + 0.003, True, b1),
            ],
            radar_gaps={1: 26.0},
        )
        all_alerts.extend(alerts)
    assert all_alerts == []


def test_trust_state_transitions_and_recovery() -> None:
    """Synthetic alerts drive TRUSTED -> SUSPECT -> UNTRUSTED and recover cleanly."""
    cfg = load_config("config.yaml")
    tm = TrustManager(cfg.ids, vehicle_ids=(0, 1))
    assert tm.states[0] is TrustState.TRUSTED
    assert tm.is_fallback_required(1) is False

    # 1 alert below suspect threshold (2) keeps TRUSTED
    assert tm.update(1.0, [Alert(1.0, 0, "replay", 1.0)]) == []
    assert tm.states[0] is TrustState.TRUSTED

    # 2nd alert inside trust_window_s escalates TRUSTED -> SUSPECT
    tr1 = tm.update(1.1, [Alert(1.1, 0, "replay", 1.0)])
    assert len(tr1) == 1
    assert tr1[0].from_state is TrustState.TRUSTED
    assert tr1[0].to_state is TrustState.SUSPECT
    assert tm.is_fallback_required(1) is True

    # More alerts escalate SUSPECT -> UNTRUSTED
    tr2 = tm.update(
        1.3,
        [
            Alert(1.2, 0, "crypto_reject", 1.0),
            Alert(1.25, 0, "crypto_reject", 1.0),
            Alert(1.3, 0, "crypto_reject", 1.0),
        ],
    )
    assert len(tr2) == 1
    assert tr2[0].from_state is TrustState.SUSPECT
    assert tr2[0].to_state is TrustState.UNTRUSTED
    assert tm.is_fallback_required(1) is True

    # Before recovery_clean_s (3.0 s) elapses after last alert (1.3 s), stay UNTRUSTED
    assert tm.update(3.5, []) == []
    assert tm.states[0] is TrustState.UNTRUSTED

    # At t = 1.3 + 3.0 = 4.3 s with no new alerts, recover back to TRUSTED
    tr_rec = tm.update(4.3, [])
    assert len(tr_rec) == 1
    assert tr_rec[0].from_state is TrustState.UNTRUSTED
    assert tr_rec[0].to_state is TrustState.TRUSTED
    assert tm.is_fallback_required(1) is False
