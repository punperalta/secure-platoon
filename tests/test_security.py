"""Unit tests for Step 3a: CA/RSU certificates, vehicle identities, and beacon signing."""

from __future__ import annotations

from dataclasses import replace

import numpy as np

from src.beacon import Beacon
from src.security import (
    CertificateAuthority,
    RejectReason,
    VehicleIdentity,
    sign_beacon,
    verify_beacon_sig,
    verify_beacon_sig_reason,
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
