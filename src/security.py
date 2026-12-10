"""Cryptographic security layer for V2X platoon beacons.

Inspired by a signcryption-style workflow, built strictly from standard
cryptographic primitives in the ``cryptography`` library (Ed25519 for
certificates and beacon signatures; symmetric encryption and key ratcheting
to be added in subsequent steps).
"""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from enum import Enum
import os
import struct
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
import numpy as np
import pandas as pd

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
    """End-to-end beacon protection, freshness validation, and verification (Step 3c)."""

    def __init__(self, config: SecurityConfig, ca: CertificateAuthority) -> None:
        """Initialize security manager with freshness and ratchet settings."""
        raise NotImplementedError("SecurityManager is implemented in Step 3c.")

    def protect_beacon(self, beacon: Beacon, sender_id: int) -> bytes:
        """Encrypt, sign, and serialize a :class:`Beacon` into a secure envelope."""
        raise NotImplementedError("SecurityManager is implemented in Step 3c.")

    def verify_and_decrypt(
        self,
        raw_payload: bytes,
        current_time: float,
    ) -> tuple[bool, Beacon | None, str]:
        """Verify cert, signature, freshness, and decrypt a received payload."""
        raise NotImplementedError("SecurityManager is implemented in Step 3c.")


_AEAD_INFO = b"secure-platoon-beacon-aead-v1"
_RATCHET_INFO = b"secure-platoon-epoch-ratchet-v1"
_AAD_STRUCT = struct.Struct("!QI")
_PLAIN_HEADER_STRUCT = struct.Struct("!III")
_CERT_PACK_STRUCT = struct.Struct("!IQddII")


@dataclass(frozen=True)
class SealedBeacon:
    """Encrypted beacon payload produced by :func:`seal`."""

    ephemeral_pubkey: bytes
    nonce: bytes
    ciphertext: bytes
    epoch_id: int
    sender_id: int


@dataclass(frozen=True)
class OpenResult:
    """Result of opening a :class:`SealedBeacon`."""

    ok: bool
    beacon: Beacon | None
    signature: bytes | None
    cert_ref: VehicleCertificate | bytes | None
    reason: RejectReason | None


def _derive_aead_key(shared_secret: bytes, epoch_id: int) -> bytes:
    """Derive an AES-256-GCM key from an X25519 shared secret via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=struct.pack("!Q", epoch_id),
        info=_AEAD_INFO,
    )
    return hkdf.derive(shared_secret)


def _aad_bytes(epoch_id: int, sender_id: int) -> bytes:
    """Bind ``epoch_id`` and ``sender_id`` as AES-GCM associated data."""
    return b"AADv1:" + _AAD_STRUCT.pack(epoch_id, sender_id)


def _encode_cert_ref(cert_ref: VehicleCertificate | bytes) -> bytes:
    """Encode a ``VehicleCertificate`` or opaque ``bytes`` reference."""
    if isinstance(cert_ref, VehicleCertificate):
        header = _CERT_PACK_STRUCT.pack(
            cert_ref.vehicle_id,
            cert_ref.serial,
            cert_ref.valid_from,
            cert_ref.valid_to,
            len(cert_ref.public_key_bytes),
            len(cert_ref.ca_signature),
        )
        return b"\x01" + header + cert_ref.public_key_bytes + cert_ref.ca_signature
    return b"\x00" + bytes(cert_ref)


def _decode_cert_ref(raw: bytes) -> VehicleCertificate | bytes:
    """Decode a serialized ``VehicleCertificate`` or raw ``bytes`` reference."""
    if not raw:
        raise ValueError("Empty cert_ref payload")
    tag, body = raw[0], raw[1:]
    if tag == 0:
        return body
    if tag != 1:
        raise ValueError("Unknown cert_ref tag")
    vid, serial, vf, vt, pk_len, sig_len = _CERT_PACK_STRUCT.unpack_from(body, 0)
    offset = _CERT_PACK_STRUCT.size
    pk = body[offset : offset + pk_len]
    sig = body[offset + pk_len : offset + pk_len + sig_len]
    if len(pk) != pk_len or len(sig) != sig_len or offset + pk_len + sig_len != len(body):
        raise ValueError("Malformed serialized certificate")
    return VehicleCertificate(vid, pk, vf, vt, serial, sig)


class LeaderKeyManager:
    """Manages the leader's current-epoch X25519 decryption key and one-way ratchet.

    Forward secrecy scope (honest guarantees and limits):
        Stealing the current epoch's private key does **not** reveal traffic
        from earlier epochs, because earlier private keys are deleted and
        overwritten on :meth:`advance_epoch` and cannot be derived backward
        through the one-way HKDF-SHA256 ratchet. Forward secrecy does **not**
        protect traffic encrypted under the current epoch, and compromising the
        leader before a ratchet exposes that active epoch.
    """

    def __init__(
        self,
        rng: np.random.Generator | None = None,
        initial_epoch: int = 0,
    ) -> None:
        """Initialize epoch ``initial_epoch`` with an X25519 keypair."""
        seed = rng.bytes(32) if rng is not None else os.urandom(32)
        self._priv_bytes = bytearray(seed)
        self._priv_key = X25519PrivateKey.from_private_bytes(bytes(self._priv_bytes))
        self.current_epoch = initial_epoch
        self.public_key_bytes: bytes = self._priv_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self.processed_ciphertexts: list[bytes] = []

    def advance_epoch(self) -> bytes:
        """Derive the next epoch's key via one-way HKDF and wipe the old key."""
        next_epoch = self.current_epoch + 1
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=struct.pack("!Q", next_epoch),
            info=_RATCHET_INFO,
        )
        next_seed = hkdf.derive(bytes(self._priv_bytes))
        for i in range(len(self._priv_bytes)):
            self._priv_bytes[i] = 0
        self._priv_key = X25519PrivateKey.from_private_bytes(next_seed)
        self._priv_bytes = bytearray(next_seed)
        self.current_epoch = next_epoch
        self.public_key_bytes = self._priv_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        return self.public_key_bytes

    def exchange(self, ephemeral_pubkey: bytes) -> bytes:
        """Perform X25519 ECDH with a sender's ephemeral public key."""
        peer_pub = X25519PublicKey.from_public_bytes(ephemeral_pubkey)
        return self._priv_key.exchange(peer_pub)


def seal(
    beacon: Beacon,
    signature: bytes,
    cert_ref: VehicleCertificate | bytes,
    leader_epoch_pubkey: bytes | X25519PublicKey,
    epoch_id: int,
    rng: np.random.Generator | None = None,
) -> SealedBeacon:
    """Encrypt ``(beacon, signature, cert_ref)`` for ``leader_epoch_pubkey``."""
    peer_pub = (
        X25519PublicKey.from_public_bytes(leader_epoch_pubkey)
        if isinstance(leader_epoch_pubkey, bytes)
        else leader_epoch_pubkey
    )
    eph_seed = rng.bytes(32) if rng is not None else os.urandom(32)
    eph_priv = X25519PrivateKey.from_private_bytes(eph_seed)
    eph_pub_bytes = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = eph_priv.exchange(peer_pub)
    aes_key = _derive_aead_key(shared, epoch_id)

    beacon_bytes = beacon.to_bytes()
    cert_bytes = _encode_cert_ref(cert_ref)
    header = _PLAIN_HEADER_STRUCT.pack(len(beacon_bytes), len(signature), len(cert_bytes))
    plaintext = header + beacon_bytes + signature + cert_bytes

    nonce = rng.bytes(12) if rng is not None else os.urandom(12)
    aad = _aad_bytes(epoch_id, beacon.sender_id)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    return SealedBeacon(
        ephemeral_pubkey=eph_pub_bytes,
        nonce=nonce,
        ciphertext=ciphertext,
        epoch_id=epoch_id,
        sender_id=beacon.sender_id,
    )


def open(sealed: SealedBeacon, key_manager: LeaderKeyManager) -> OpenResult:
    """Decrypt a :class:`SealedBeacon` using ``key_manager``'s current epoch key."""
    if sealed.epoch_id != key_manager.current_epoch:
        return OpenResult(False, None, None, None, RejectReason.UNKNOWN_EPOCH)
    try:
        shared = key_manager.exchange(sealed.ephemeral_pubkey)
        aes_key = _derive_aead_key(shared, sealed.epoch_id)
        aad = _aad_bytes(sealed.epoch_id, sealed.sender_id)
        plaintext = AESGCM(aes_key).decrypt(sealed.nonce, sealed.ciphertext, aad)
        b_len, s_len, c_len = _PLAIN_HEADER_STRUCT.unpack_from(plaintext, 0)
        off = _PLAIN_HEADER_STRUCT.size
        b_bytes = plaintext[off : off + b_len]
        s_bytes = plaintext[off + b_len : off + b_len + s_len]
        c_bytes = plaintext[off + b_len + s_len : off + b_len + s_len + c_len]
        if len(plaintext) != off + b_len + s_len + c_len:
            return OpenResult(False, None, None, None, RejectReason.DECRYPT_FAIL)
        beacon = Beacon.from_bytes(b_bytes)
        cert_ref = _decode_cert_ref(c_bytes)
    except (InvalidTag, ValueError, struct.error):
        return OpenResult(False, None, None, None, RejectReason.DECRYPT_FAIL)
    return OpenResult(True, beacon, s_bytes, cert_ref, None)


@dataclass
class SecurityReceiverState:
    """Receiver-side verification state tracking CA, epoch key, and per-sender seq."""

    ca: CertificateAuthority
    key_manager: LeaderKeyManager
    delta_T: float
    last_seq: dict[int, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ProcessResult:
    """Outcome of verifying a single sealed beacon."""

    accepted: bool
    reject_reason: RejectReason | None
    beacon: Beacon | None
    timings: dict[str, float]


@dataclass(frozen=True)
class BatchVerifyResult:
    """Aggregated outcomes and wall-clock timings for sequential or batch verification."""

    results: list[ProcessResult]
    batch_time_s: float
    mean_per_msg_s: float
    mode: str


def _resolve_cert(cert_ref: VehicleCertificate | bytes | None) -> VehicleCertificate | None:
    """Return ``VehicleCertificate`` if present in ``cert_ref``."""
    return cert_ref if isinstance(cert_ref, VehicleCertificate) else None


def _check_freshness_and_seq(
    beacon: Beacon,
    sealed_sender_id: int,
    now: float,
    state: SecurityReceiverState,
) -> RejectReason | None:
    """Run cheap sender-binding, freshness window, and monotonic seq checks."""
    if beacon.sender_id != sealed_sender_id:
        return RejectReason.BAD_SIG
    age = now - beacon.timestamp
    if age < 0.0 or age > state.delta_T:
        return RejectReason.STALE
    prev_seq = state.last_seq.get(beacon.sender_id)
    if prev_seq is not None and beacon.seq <= prev_seq:
        return RejectReason.REPLAY_SEQ
    return None


def process_beacon(
    sealed: SealedBeacon,
    now: float,
    state: SecurityReceiverState,
) -> ProcessResult:
    """Decrypt, parse, check freshness/seq, and verify cert + Ed25519 signature."""
    t0 = time.perf_counter()
    opened = open(sealed, state.key_manager)
    t_dec = time.perf_counter()
    if not opened.ok or opened.beacon is None or opened.signature is None:
        return ProcessResult(
            accepted=False,
            reject_reason=opened.reason,
            beacon=None,
            timings={"decrypt_s": t_dec - t0, "verify_s": 0.0, "total_s": t_dec - t0},
        )

    cheap_err = _check_freshness_and_seq(opened.beacon, sealed.sender_id, now, state)
    if cheap_err is not None:
        t_end = time.perf_counter()
        return ProcessResult(
            accepted=False,
            reject_reason=cheap_err,
            beacon=None,
            timings={"decrypt_s": t_dec - t0, "verify_s": 0.0, "total_s": t_end - t0},
        )

    cert = _resolve_cert(opened.cert_ref)
    if cert is None:
        t_end = time.perf_counter()
        return ProcessResult(
            accepted=False,
            reject_reason=RejectReason.BAD_CERT,
            beacon=None,
            timings={"decrypt_s": t_dec - t0, "verify_s": t_end - t_dec, "total_s": t_end - t0},
        )

    sig_ok, sig_err = verify_beacon_sig_reason(
        opened.beacon, opened.signature, cert, state.ca, now=now
    )
    t_end = time.perf_counter()
    timings = {"decrypt_s": t_dec - t0, "verify_s": t_end - t_dec, "total_s": t_end - t0}
    if not sig_ok:
        return ProcessResult(False, sig_err, None, timings)

    state.last_seq[opened.beacon.sender_id] = opened.beacon.seq
    return ProcessResult(True, None, opened.beacon, timings)


def _expand_times(now: float | Sequence[float], count: int) -> list[float]:
    """Normalize a scalar or sequence of timestamps to length ``count``."""
    if isinstance(now, (int, float)):
        return [float(now)] * count
    if len(now) != count:
        raise ValueError("Length of timestamps must match length of sealed beacons.")
    return [float(t) for t in now]


def verify_sequential(
    sealed_beacons: Sequence[SealedBeacon],
    now: float | Sequence[float],
    state: SecurityReceiverState,
) -> BatchVerifyResult:
    """Verify sealed beacons one by one in sequence."""
    times = _expand_times(now, len(sealed_beacons))
    t0 = time.perf_counter()
    results = [process_beacon(sb, t_i, state) for sb, t_i in zip(sealed_beacons, times)]
    total = time.perf_counter() - t0
    mean_s = total / len(results) if results else 0.0
    return BatchVerifyResult(results=results, batch_time_s=total, mean_per_msg_s=mean_s, mode="sequential")


def _verify_sig_task(
    args: tuple[Beacon, bytes, VehicleCertificate | None, CertificateAuthority, float],
) -> tuple[bool, RejectReason | None, float]:
    """Worker-pool task running stateless cert and Ed25519 signature verification."""
    beacon, sig, cert, ca, t_i = args
    t0 = time.perf_counter()
    if cert is None:
        return False, RejectReason.BAD_CERT, time.perf_counter() - t0
    ok, err = verify_beacon_sig_reason(beacon, sig, cert, ca, now=t_i)
    return ok, err, time.perf_counter() - t0


def verify_batch(
    sealed_beacons: Sequence[SealedBeacon],
    now: float | Sequence[float],
    state: SecurityReceiverState,
    max_workers: int | None = None,
) -> BatchVerifyResult:
    """Verify a batch of sealed beacons using honest parallel worker processing.

    The ``cryptography`` library exposes no algebraic Ed25519 batch
    verification primitive, so this function decrypts and parses all payloads
    first, verifies certificates and Ed25519 signatures in a
    ``ThreadPoolExecutor`` worker pool, and then applies stateful freshness and
    strict-monotonic sequence checks in order. For small batch sizes, worker-pool
    overhead may exceed sequential verification; timings are recorded honestly.
    """
    times = _expand_times(now, len(sealed_beacons))
    t0 = time.perf_counter()
    opened_items: list[tuple[OpenResult, float]] = []
    for sb in sealed_beacons:
        ts = time.perf_counter()
        opened_items.append((open(sb, state.key_manager), time.perf_counter() - ts))

    verify_indices: list[int] = []
    tasks: list[tuple[Beacon, bytes, VehicleCertificate | None, CertificateAuthority, float]] = []
    for idx, ((opened, _), t_i) in enumerate(zip(opened_items, times)):
        if opened.ok and opened.beacon is not None and opened.signature is not None:
            verify_indices.append(idx)
            tasks.append((opened.beacon, opened.signature, _resolve_cert(opened.cert_ref), state.ca, t_i))

    sig_outcomes: dict[int, tuple[bool, RejectReason | None, float]] = {}
    if tasks:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for idx, outcome in zip(verify_indices, pool.map(_verify_sig_task, tasks)):
                sig_outcomes[idx] = outcome

    results: list[ProcessResult] = []
    for idx, (sb, (opened, dec_s), t_i) in enumerate(zip(sealed_beacons, opened_items, times)):
        if not opened.ok or opened.beacon is None:
            results.append(ProcessResult(False, opened.reason, None, {"decrypt_s": dec_s, "verify_s": 0.0, "total_s": dec_s}))
            continue
        cheap_err = _check_freshness_and_seq(opened.beacon, sb.sender_id, t_i, state)
        if cheap_err is not None:
            results.append(ProcessResult(False, cheap_err, None, {"decrypt_s": dec_s, "verify_s": 0.0, "total_s": dec_s}))
            continue
        sig_ok, sig_err, ver_s = sig_outcomes[idx]
        if not sig_ok:
            results.append(ProcessResult(False, sig_err, None, {"decrypt_s": dec_s, "verify_s": ver_s, "total_s": dec_s + ver_s}))
            continue
        state.last_seq[opened.beacon.sender_id] = opened.beacon.seq
        results.append(ProcessResult(True, None, opened.beacon, {"decrypt_s": dec_s, "verify_s": ver_s, "total_s": dec_s + ver_s}))

    total = time.perf_counter() - t0
    mean_s = total / len(results) if results else 0.0
    return BatchVerifyResult(results=results, batch_time_s=total, mean_per_msg_s=mean_s, mode="batch")


def forward_privacy_demo(seed: int = 42) -> pd.DataFrame:
    """Simulate epochs 1..10, steal the epoch-10 key, and test decryption."""
    rng = np.random.default_rng(seed)
    ca = CertificateAuthority(cert_validity_s=300.0, rng=rng)
    identity = VehicleIdentity.create(1, ca, valid_from=0.0, valid_to=300.0, rng=rng)
    km = LeaderKeyManager(rng=rng, initial_epoch=1)

    logged: dict[int, SealedBeacon] = {}
    for epoch in range(1, 11):
        beacon = Beacon(
            sender_id=1,
            seq=epoch,
            timestamp=float(epoch),
            position=20.0 * epoch,
            speed=20.0,
            accel=0.0,
        )
        sig = sign_beacon(beacon, identity)
        sealed = seal(beacon, sig, identity.cert, km.public_key_bytes, epoch, rng=rng)
        logged[epoch] = sealed
        km.processed_ciphertexts.append(sealed.ciphertext)
        if epoch < 10:
            km.advance_epoch()

    # Stolen key manager at epoch 10 holds only epoch 10's private key.
    rows: list[dict[str, object]] = []
    for epoch in range(1, 11):
        res_direct = open(logged[epoch], km)
        res_relabelled = open(replace(logged[epoch], epoch_id=km.current_epoch), km)
        rows.append(
            {
                "epoch": epoch,
                "stolen_key_epoch": km.current_epoch,
                "decrypted": res_direct.ok,
                "reject_reason": res_direct.reason.value if res_direct.reason else "NONE",
                "relabelled_attempt_ok": res_relabelled.ok,
                "recovered_seq": res_direct.beacon.seq if res_direct.beacon else None,
            }
        )
    return pd.DataFrame(rows)


_WIRE_SEALED_PREFIX = b"SLv1:"
_WIRE_SIGNED_PREFIX = b"SBv1:"
_WIRE_SEALED_HDR = struct.Struct("!QIIII")
_WIRE_SIGNED_HDR = struct.Struct("!III")


def serialize_sealed_beacon(sealed: SealedBeacon) -> bytes:
    """Serialize a :class:`SealedBeacon` into wire bytes for V2X transport."""
    hdr = _WIRE_SEALED_HDR.pack(
        sealed.epoch_id,
        sealed.sender_id,
        len(sealed.ephemeral_pubkey),
        len(sealed.nonce),
        len(sealed.ciphertext),
    )
    return _WIRE_SEALED_PREFIX + hdr + sealed.ephemeral_pubkey + sealed.nonce + sealed.ciphertext


def deserialize_sealed_beacon(data: bytes) -> SealedBeacon:
    """Deserialize wire bytes into a :class:`SealedBeacon`."""
    if not data.startswith(_WIRE_SEALED_PREFIX):
        raise ValueError("Invalid sealed beacon wire prefix.")
    off = len(_WIRE_SEALED_PREFIX)
    epoch_id, sender_id, pk_len, n_len, ct_len = _WIRE_SEALED_HDR.unpack_from(data, off)
    off += _WIRE_SEALED_HDR.size
    eph = data[off : off + pk_len]
    nonce = data[off + pk_len : off + pk_len + n_len]
    ct = data[off + pk_len + n_len : off + pk_len + n_len + ct_len]
    if len(data) != off + pk_len + n_len + ct_len:
        raise ValueError("Truncated or trailing bytes in sealed beacon.")
    return SealedBeacon(eph, nonce, ct, epoch_id, sender_id)


def serialize_signed_beacon(
    beacon: Beacon,
    signature: bytes,
    cert: VehicleCertificate,
) -> bytes:
    """Serialize a signed plaintext beacon and certificate for follower V2X links."""
    b_bytes = beacon.to_bytes()
    c_bytes = _encode_cert_ref(cert)
    hdr = _WIRE_SIGNED_HDR.pack(len(b_bytes), len(signature), len(c_bytes))
    return _WIRE_SIGNED_PREFIX + hdr + b_bytes + signature + c_bytes


def deserialize_signed_beacon(
    data: bytes,
) -> tuple[Beacon, bytes, VehicleCertificate]:
    """Deserialize signed beacon wire bytes into ``(beacon, signature, cert)``."""
    if not data.startswith(_WIRE_SIGNED_PREFIX):
        raise ValueError("Invalid signed beacon wire prefix.")
    off = len(_WIRE_SIGNED_PREFIX)
    b_len, s_len, c_len = _WIRE_SIGNED_HDR.unpack_from(data, off)
    off += _WIRE_SIGNED_HDR.size
    b_bytes = data[off : off + b_len]
    sig = data[off + b_len : off + b_len + s_len]
    c_bytes = data[off + b_len + s_len : off + b_len + s_len + c_len]
    if len(data) != off + b_len + s_len + c_len:
        raise ValueError("Malformed signed beacon payload.")
    cert = _decode_cert_ref(c_bytes)
    if not isinstance(cert, VehicleCertificate):
        raise ValueError("Expected VehicleCertificate in signed beacon.")
    return Beacon.from_bytes(b_bytes), sig, cert
