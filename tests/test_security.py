"""Unit tests for Step 3a: CA/RSU certificates, vehicle identities, and beacon signing."""

from __future__ import annotations

from dataclasses import replace

import numpy as np

from src.beacon import Beacon
from src.security import (
    CertificateAuthority,
    LeaderKeyManager,
    RejectReason,
    SecurityReceiverState,
    VehicleIdentity,
    forward_privacy_demo,
    open as open_sealed_beacon,
    process_beacon,
    seal,
    sign_beacon,
    verify_batch,
    verify_beacon_sig,
    verify_beacon_sig_reason,
    verify_sequential,
)


def _setup_ca_and_vehicle(
    valid_from: float = 0.0,
    valid_to: float = 100.0,
) -> tuple[CertificateAuthority, VehicleIdentity, Beacon]:
    """Create a deterministic CA, vehicle identity, and sample beacon."""
    rng = np.random.default_rng(101)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=valid_from, valid_to=valid_to, rng=rng)
    beacon = Beacon(sender_id=1, seq=7, timestamp=10.0, position=120.0, speed=20.0, accel=0.5)
    return ca, identity, beacon


def test_valid_signature_accepted() -> None:
    """Valid cert and matching Ed25519 signature are accepted."""
    ca, identity, beacon = _setup_ca_and_vehicle()
    sig = sign_beacon(beacon, identity)

    assert len(sig) == 64
    assert ca.verify_cert(identity.cert, now=10.0) is True
    ok, reason = verify_beacon_sig_reason(beacon, sig, identity.cert, ca, now=10.0)
    assert ok is True
    assert reason is None
    assert verify_beacon_sig(beacon, sig, identity.cert, ca, now=10.0) is True


def test_tampered_beacon_rejected() -> None:
    """Modifying any beacon field invalidates the signature (BAD_SIG)."""
    ca, identity, beacon = _setup_ca_and_vehicle()
    sig = sign_beacon(beacon, identity)
    assert verify_beacon_sig(beacon, sig, identity.cert, ca, now=10.0) is True

    tampered = replace(beacon, accel=beacon.accel + 2.5)
    ok, reason = verify_beacon_sig_reason(tampered, sig, identity.cert, ca, now=10.0)
    assert ok is False
    assert reason is RejectReason.BAD_SIG
    assert verify_beacon_sig(tampered, sig, identity.cert, ca, now=10.0) is False


def test_wrong_key_signature_rejected() -> None:
    """Signing with another keypair or mismatched cert identity is rejected."""
    rng = np.random.default_rng(202)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    id_target = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    id_attacker = VehicleIdentity.create(2, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    beacon = Beacon(sender_id=1, seq=1, timestamp=10.0, position=50.0, speed=20.0, accel=0.0)

    forged_sig = sign_beacon(beacon, id_attacker)
    ok_wrong_key, reason_wrong_key = verify_beacon_sig_reason(
        beacon, forged_sig, id_target.cert, ca, now=10.0
    )
    assert ok_wrong_key is False
    assert reason_wrong_key is RejectReason.BAD_SIG

    ok_wrong_id, reason_wrong_id = verify_beacon_sig_reason(
        beacon, forged_sig, id_attacker.cert, ca, now=10.0
    )
    assert ok_wrong_id is False
    assert reason_wrong_id is RejectReason.BAD_CERT


def test_expired_cert_rejected() -> None:
    """Valid signature with an expired or not-yet-valid certificate is rejected."""
    ca, identity, beacon = _setup_ca_and_vehicle(valid_from=5.0, valid_to=20.0)
    sig = sign_beacon(beacon, identity)

    assert verify_beacon_sig(beacon, sig, identity.cert, ca, now=10.0) is True

    late_beacon = replace(beacon, timestamp=25.0)
    late_sig = sign_beacon(late_beacon, identity)
    assert ca.verify_cert(identity.cert, now=25.0) is False
    ok_late, reason_late = verify_beacon_sig_reason(
        late_beacon, late_sig, identity.cert, ca, now=25.0
    )
    assert ok_late is False
    assert reason_late is RejectReason.BAD_CERT

    early_beacon = replace(beacon, timestamp=2.0)
    early_sig = sign_beacon(early_beacon, identity)
    assert ca.verify_cert(identity.cert, now=2.0) is False
    assert verify_beacon_sig(early_beacon, early_sig, identity.cert, ca, now=2.0) is False


def test_revoked_cert_rejected() -> None:
    """Revoking a certificate serial causes immediate rejection (REVOKED)."""
    ca, identity, beacon = _setup_ca_and_vehicle()
    sig = sign_beacon(beacon, identity)
    assert verify_beacon_sig(beacon, sig, identity.cert, ca, now=10.0) is True

    ca.revoke(identity.cert.serial)
    assert ca.is_revoked(identity.cert.serial) is True
    assert ca.verify_cert(identity.cert, now=10.0) is False

    ok, reason = verify_beacon_sig_reason(beacon, sig, identity.cert, ca, now=10.0)
    assert ok is False
    assert reason is RejectReason.REVOKED
    assert verify_beacon_sig(beacon, sig, identity.cert, ca, now=10.0) is False


def test_seal_open_roundtrip() -> None:
    """Sealing and opening recovers exact beacon, signature, and certificate."""
    rng = np.random.default_rng(303)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    beacon = Beacon(sender_id=1, seq=12, timestamp=15.0, position=210.5, speed=21.5, accel=0.2)
    sig = sign_beacon(beacon, identity)

    sealed = seal(beacon, sig, identity.cert, km.public_key_bytes, km.current_epoch, rng=rng)
    res = open_sealed_beacon(sealed, km)

    assert res.ok is True
    assert res.reason is None
    assert res.beacon == beacon
    assert res.signature == sig
    assert res.cert_ref == identity.cert
    assert verify_beacon_sig(res.beacon, res.signature, res.cert_ref, ca, now=15.0) is True


def test_tampered_ciphertext_fails() -> None:
    """Tampering ciphertext or AAD-bound sender_id fails with DECRYPT_FAIL."""
    rng = np.random.default_rng(404)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    beacon = Beacon(sender_id=1, seq=3, timestamp=5.0, position=80.0, speed=20.0, accel=0.0)
    sig = sign_beacon(beacon, identity)

    sealed = seal(beacon, sig, identity.cert, km.public_key_bytes, km.current_epoch, rng=rng)
    bad_ct = bytearray(sealed.ciphertext)
    bad_ct[0] ^= 0xFF
    tampered = replace(sealed, ciphertext=bytes(bad_ct))

    res = open_sealed_beacon(tampered, km)
    assert res.ok is False
    assert res.reason is RejectReason.DECRYPT_FAIL

    spoofed_aad = replace(sealed, sender_id=2)
    res_aad = open_sealed_beacon(spoofed_aad, km)
    assert res_aad.ok is False
    assert res_aad.reason is RejectReason.DECRYPT_FAIL


def test_wrong_epoch_fails() -> None:
    """Sealed beacon tagged with a non-current epoch fails with UNKNOWN_EPOCH."""
    rng = np.random.default_rng(505)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=2)
    beacon = Beacon(sender_id=1, seq=9, timestamp=12.0, position=95.0, speed=19.0, accel=-0.3)
    sig = sign_beacon(beacon, identity)

    sealed = seal(beacon, sig, identity.cert, km.public_key_bytes, epoch_id=99, rng=rng)
    res = open_sealed_beacon(sealed, km)
    assert res.ok is False
    assert res.reason is RejectReason.UNKNOWN_EPOCH


def test_advance_epoch_drops_old_key() -> None:
    """After advance_epoch, previous-epoch ciphertexts can no longer be opened."""
    rng = np.random.default_rng(606)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    old_pubkey = km.public_key_bytes
    beacon = Beacon(sender_id=1, seq=1, timestamp=1.0, position=30.0, speed=20.0, accel=0.1)
    sig = sign_beacon(beacon, identity)

    old_sealed = seal(beacon, sig, identity.cert, old_pubkey, epoch_id=0, rng=rng)
    assert open_sealed_beacon(old_sealed, km).ok is True

    new_pubkey = km.advance_epoch()
    assert km.current_epoch == 1
    assert new_pubkey != old_pubkey

    res_old = open_sealed_beacon(old_sealed, km)
    assert res_old.ok is False
    assert res_old.reason is RejectReason.UNKNOWN_EPOCH

    relabelled = replace(old_sealed, epoch_id=1)
    res_relabelled = open_sealed_beacon(relabelled, km)
    assert res_relabelled.ok is False
    assert res_relabelled.reason is RejectReason.DECRYPT_FAIL


def test_nonces_unique_across_10000_seals() -> None:
    """Every seal invocation uses a distinct 12-byte nonce across 10,000 seals."""
    rng = np.random.default_rng(707)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    beacon = Beacon(sender_id=1, seq=0, timestamp=0.5, position=10.0, speed=20.0, accel=0.0)
    sig = sign_beacon(beacon, identity)

    nonces = {
        seal(beacon, sig, b"cert1", km.public_key_bytes, 0, rng=rng).nonce
        for _ in range(10_000)
    }
    assert len(nonces) == 10_000
    assert all(len(n) == 12 for n in nonces)


def test_replayed_beacon_rejected_seq() -> None:
    """Replayed or non-increasing sequence numbers are rejected with REPLAY_SEQ."""
    rng = np.random.default_rng(808)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15)

    b1 = Beacon(sender_id=1, seq=5, timestamp=10.0, position=100.0, speed=20.0, accel=0.0)
    s1 = seal(b1, sign_beacon(b1, identity), identity.cert, km.public_key_bytes, 0, rng=rng)
    assert process_beacon(s1, now=10.05, state=state).accepted is True

    replay_same = process_beacon(s1, now=10.08, state=state)
    assert replay_same.accepted is False
    assert replay_same.reject_reason is RejectReason.REPLAY_SEQ

    b_older_seq = Beacon(sender_id=1, seq=4, timestamp=10.10, position=102.0, speed=20.0, accel=0.0)
    s_older = seal(
        b_older_seq, sign_beacon(b_older_seq, identity), identity.cert, km.public_key_bytes, 0, rng=rng
    )
    replay_lower = process_beacon(s_older, now=10.12, state=state)
    assert replay_lower.accepted is False
    assert replay_lower.reject_reason is RejectReason.REPLAY_SEQ


def test_stale_timestamp_rejected() -> None:
    """Beacons outside [0, delta_T] freshness window are rejected with STALE."""
    rng = np.random.default_rng(909)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)
    state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15)

    beacon = Beacon(sender_id=1, seq=1, timestamp=10.0, position=100.0, speed=20.0, accel=0.0)
    sealed = seal(beacon, sign_beacon(beacon, identity), identity.cert, km.public_key_bytes, 0, rng=rng)

    stale_res = process_beacon(sealed, now=10.20, state=state)
    assert stale_res.accepted is False
    assert stale_res.reject_reason is RejectReason.STALE

    future_res = process_beacon(sealed, now=9.95, state=state)
    assert future_res.accepted is False
    assert future_res.reject_reason is RejectReason.STALE


def test_sequential_and_batch_identical() -> None:
    """Sequential and parallel batch verification produce identical outcomes."""
    rng = np.random.default_rng(1010)
    ca = CertificateAuthority(cert_validity_s=100.0, rng=rng)
    id1 = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    id2 = VehicleIdentity.create(2, ca, valid_from=0.0, valid_to=100.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=0)

    b1 = Beacon(sender_id=1, seq=1, timestamp=20.0, position=200.0, speed=20.0, accel=0.1)
    b2 = Beacon(sender_id=2, seq=1, timestamp=20.0, position=170.0, speed=20.0, accel=0.0)
    b1_stale = Beacon(sender_id=1, seq=2, timestamp=19.0, position=180.0, speed=20.0, accel=0.0)
    b1_next = Beacon(sender_id=1, seq=3, timestamp=20.02, position=200.4, speed=20.0, accel=0.1)

    s1 = seal(b1, sign_beacon(b1, id1), id1.cert, km.public_key_bytes, 0, rng=rng)
    s1_replay = s1
    s2 = seal(b2, sign_beacon(b2, id2), id2.cert, km.public_key_bytes, 0, rng=rng)
    s_stale = seal(b1_stale, sign_beacon(b1_stale, id1), id1.cert, km.public_key_bytes, 0, rng=rng)
    s_bad_ct = replace(s2, ciphertext=bytes([s2.ciphertext[0] ^ 0xFF]) + s2.ciphertext[1:])
    s_bad_epoch = seal(b1_next, sign_beacon(b1_next, id1), id1.cert, km.public_key_bytes, 5, rng=rng)
    s1_next = seal(b1_next, sign_beacon(b1_next, id1), id1.cert, km.public_key_bytes, 0, rng=rng)

    batch = [s1, s1_replay, s2, s_stale, s_bad_ct, s_bad_epoch, s1_next]
    now = 20.05

    seq_state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15)
    batch_state = SecurityReceiverState(ca=ca, key_manager=km, delta_T=0.15)

    seq_out = verify_sequential(batch, now, seq_state)
    par_out = verify_batch(batch, now, batch_state, max_workers=2)

    assert [(r.accepted, r.reject_reason, r.beacon) for r in seq_out.results] == [
        (r.accepted, r.reject_reason, r.beacon) for r in par_out.results
    ]
    assert [r.reject_reason for r in seq_out.results] == [
        None,
        RejectReason.REPLAY_SEQ,
        None,
        RejectReason.STALE,
        RejectReason.DECRYPT_FAIL,
        RejectReason.UNKNOWN_EPOCH,
        None,
    ]
    assert seq_out.batch_time_s >= 0.0 and par_out.batch_time_s >= 0.0
    assert seq_state.last_seq == batch_state.last_seq == {1: 3, 2: 1}


def test_forward_privacy_demo() -> None:
    """Stolen epoch-10 key decrypts epoch 10 but fails on earlier epochs (e.g., epoch 3)."""
    df = forward_privacy_demo(seed=42)

    assert len(df) == 10
    epoch3 = df.loc[df["epoch"] == 3].iloc[0]
    epoch10 = df.loc[df["epoch"] == 10].iloc[0]

    assert bool(epoch3["decrypted"]) is False
    assert bool(epoch3["relabelled_attempt_ok"]) is False
    assert epoch3["reject_reason"] == RejectReason.UNKNOWN_EPOCH.value
    assert (df.loc[df["epoch"] < 10, "decrypted"] == False).all()  # noqa: E712

    assert bool(epoch10["decrypted"]) is True
    assert epoch10["reject_reason"] == "NONE"
    assert int(epoch10["recovered_seq"]) == 10
