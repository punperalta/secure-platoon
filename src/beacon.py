"""V2X Beacon schema and deterministic binary/JSON serialization.

Defines the fixed :class:`Beacon` payload shared across platoon vehicles,
network transport, cryptographic signing/encryption, attack injection,
and the rule-based IDS.

Fixed schema fields (do not rename):
    - ``sender_id``
    - ``seq``
    - ``timestamp``
    - ``position``
    - ``speed``
    - ``accel``
"""

from __future__ import annotations

from dataclasses import dataclass
import struct

_BEACON_STRUCT = struct.Struct("!IIdddd")


@dataclass(frozen=True)
class Beacon:
    """Immutable V2X cooperative awareness beacon with fixed schema."""

    sender_id: int
    seq: int
    timestamp: float
    position: float
    speed: float
    accel: float

    def to_bytes(self) -> bytes:
        """Serialize the beacon fields into a canonical byte representation."""
        return _BEACON_STRUCT.pack(
            self.sender_id,
            self.seq,
            self.timestamp,
            self.position,
            self.speed,
            self.accel,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> Beacon:
        """Deserialize a canonical byte payload into a :class:`Beacon`."""
        sender_id, seq, timestamp, position, speed, accel = _BEACON_STRUCT.unpack(data)
        return cls(
            sender_id=sender_id,
            seq=seq,
            timestamp=timestamp,
            position=position,
            speed=speed,
            accel=accel,
        )
