"""Cryptographic security layer for V2X platoon beacons.

Inspired by a signcryption-style workflow, built strictly from standard
cryptographic primitives in the ``cryptography`` library (Ed25519 for
certificates and beacon signatures; symmetric encryption and key ratcheting
to be added in subsequent steps).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
import numpy as np

from src.beacon import Beacon
from src.config import SecurityConfig

_CERT_PREFIX = b"CERTv1:"
_BEACON_PREFIX = b"BEACONv1:"
_CERT_STRUCT = struct.Struct("!IQddI")


class RejectReason(str, Enum):
    """Reason codes explaining why a received V2X beacon was rejected."""

    BAD_SIG = "BAD_SIG"
    BAD_CERT = "BAD_CERT"
    REVOKED = "REVOKED"
    STALE = "STALE"
    REPLAY_SEQ = "REPLAY_SEQ"
    DECRYPT_FAIL = "DECRYPT_FAIL"
    UNKNOWN_EPOCH = "UNKNOWN_EPOCH"


@dataclass(frozen=True)
class VehicleCertificate:
    """CA-signed identity certificate binding a vehicle ID to its public key."""

    vehicle_id: int
    public_key_bytes: bytes
    valid_from: float
    valid_to: float
    serial: int
    ca_signature: bytes


@dataclass(frozen=True)
class SecureEnvelope:
    """Authenticated and encrypted V2X beacon transmission container."""

    sender_id: int
    epoch: int
    seq: int
    timestamp: float
    ciphertext: bytes
    nonce: bytes
    signature: bytes
    certificate: VehicleCertificate


def _generate_ed25519_keypair(
    rng: np.random.Generator | None = None,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate an Ed25519 keypair, seeded from ``rng`` when provided."""
    if rng is not None:
        priv = Ed25519PrivateKey.from_private_bytes(rng.bytes(32))
    else:
        priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def _cert_body_bytes(
    vehicle_id: int,
    public_key_bytes: bytes,
    valid_from: float,
    valid_to: float,
    serial: int,
) -> bytes:
    """Serialize certificate fields canonically for CA signing/verification."""
    header = _CERT_STRUCT.pack(
        vehicle_id,
        serial,
        valid_from,
        valid_to,
        len(public_key_bytes),
    )
    return _CERT_PREFIX + header + public_key_bytes


class CertificateAuthority:
    """Trusted CA/RSU issuing, verifying, and revoking Ed25519 vehicle certs."""

    def __init__(
        self,
        cert_validity_s: float = 300.0,
        rng: np.random.Generator | None = None,
    ) -> None:
        """Initialize CA root Ed25519 keypair and empty revocation list."""
        self.cert_validity_s = cert_validity_s
        self._private_key, self.public_key = _generate_ed25519_keypair(rng)
        self._next_serial = 1
        self._revoked_serials: set[int] = set()

    def issue_certificate(
        self,
        vehicle_id: int,
        public_key_bytes: bytes,
        valid_from: float = 0.0,
        valid_to: float | None = None,
    ) -> VehicleCertificate:
        """Issue a CA-signed certificate for ``vehicle_id``."""
        serial = self._next_serial
        self._next_serial += 1
        expiry = valid_from + self.cert_validity_s if valid_to is None else valid_to
        body = _cert_body_bytes(vehicle_id, public_key_bytes, valid_from, expiry, serial)
        ca_sig = self._private_key.sign(body)
        return VehicleCertificate(
            vehicle_id=vehicle_id,
            public_key_bytes=public_key_bytes,
            valid_from=valid_from,
            valid_to=expiry,
            serial=serial,
            ca_signature=ca_sig,
        )

    def revoke(self, serial: int) -> None:
        """Add certificate ``serial`` to the revocation list."""
        self._revoked_serials.add(serial)

    def is_revoked(self, serial: int) -> bool:
        """Return True if ``serial`` has been revoked."""
        return serial in self._revoked_serials

    def check_cert(self, cert: VehicleCertificate, now: float) -> RejectReason | None:
        """Validate revocation, validity window, and CA signature on ``cert``."""
        if cert.serial in self._revoked_serials:
            return RejectReason.REVOKED
        if now < cert.valid_from or now > cert.valid_to:
            return RejectReason.BAD_CERT
        body = _cert_body_bytes(
            cert.vehicle_id,
            cert.public_key_bytes,
            cert.valid_from,
            cert.valid_to,
            cert.serial,
        )
        try:
            self.public_key.verify(cert.ca_signature, body)
        except InvalidSignature:
            return RejectReason.BAD_CERT
        return None

    def verify_cert(self, cert: VehicleCertificate, now: float) -> bool:
        """Return True iff ``cert`` is unrevoked, valid at ``now``, and CA-signed."""
        return self.check_cert(cert, now) is None


RSU = CertificateAuthority


@dataclass(frozen=True)
class VehicleIdentity:
    """Vehicle Ed25519 keypair bundled with its CA-issued certificate."""

    vehicle_id: int
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    cert: VehicleCertificate

    @property
    def public_key_bytes(self) -> bytes:
        """Return raw 32-byte Ed25519 public key."""
        return self.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    @classmethod
    def create(
        cls,
        vehicle_id: int,
        ca: CertificateAuthority,
        valid_from: float = 0.0,
        valid_to: float | None = None,
        rng: np.random.Generator | None = None,
    ) -> VehicleIdentity:
        """Generate an Ed25519 keypair and obtain a certificate from ``ca``."""
        priv, pub = _generate_ed25519_keypair(rng)
        pub_bytes = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
        cert = ca.issue_certificate(vehicle_id, pub_bytes, valid_from, valid_to)
        return cls(vehicle_id=vehicle_id, private_key=priv, public_key=pub, cert=cert)


def sign_beacon(beacon: Beacon, identity: VehicleIdentity) -> bytes:
    """Sign canonical serialization of ``beacon`` using ``identity``'s private key."""
    return identity.private_key.sign(_BEACON_PREFIX + beacon.to_bytes())


def verify_beacon_sig_reason(
    beacon: Beacon,
    signature: bytes,
    cert: VehicleCertificate,
    ca: CertificateAuthority,
    now: float | None = None,
) -> tuple[bool, RejectReason | None]:
    """Verify cert, sender binding, and Ed25519 signature, returning reason on failure."""
    check_time = beacon.timestamp if now is None else now
    cert_err = ca.check_cert(cert, check_time)
    if cert_err is not None:
        return False, cert_err
    if cert.vehicle_id != beacon.sender_id:
        return False, RejectReason.BAD_CERT
    try:
        pub = Ed25519PublicKey.from_public_bytes(cert.public_key_bytes)
        pub.verify(signature, _BEACON_PREFIX + beacon.to_bytes())
    except (ValueError, InvalidSignature):
        return False, RejectReason.BAD_SIG
    return True, None


def verify_beacon_sig(
    beacon: Beacon,
    signature: bytes,
    cert: VehicleCertificate,
    ca: CertificateAuthority,
    now: float | None = None,
) -> bool:
    """Return True iff ``cert`` is valid and ``signature`` matches ``beacon``."""
    ok, _ = verify_beacon_sig_reason(beacon, signature, cert, ca, now=now)
    return ok


class KeyRatchet:
    """Epoch-based symmetric key ratchet for forward secrecy (Step 3b)."""

    def __init__(self, root_key: bytes, epoch_length: int) -> None:
        """Initialize key ratchet state from a shared root secret."""
        raise NotImplementedError("KeyRatchet is implemented in Step 3b.")

    def key_for_epoch(self, epoch: int) -> bytes:
        """Derive the symmetric encryption key for the given ``epoch``."""
        raise NotImplementedError("KeyRatchet is implemented in Step 3b.")


class SecurityManager:
    """End-to-end beacon protection, freshness validation, and verification (Step 3b/3c)."""

    def __init__(self, config: SecurityConfig, ca: CertificateAuthority) -> None:
        """Initialize security manager with freshness and ratchet settings."""
        raise NotImplementedError("SecurityManager is implemented in Step 3b/3c.")

    def protect_beacon(self, beacon: Beacon, sender_id: int) -> bytes:
        """Encrypt, sign, and serialize a :class:`Beacon` into a secure envelope."""
        raise NotImplementedError("SecurityManager is implemented in Step 3b/3c.")

    def verify_and_decrypt(
        self,
        raw_payload: bytes,
        current_time: float,
    ) -> tuple[bool, Beacon | None, str]:
        """Verify cert, signature, freshness, and decrypt a received payload."""
        raise NotImplementedError("SecurityManager is implemented in Step 3b/3c.")
