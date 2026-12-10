"""Simulated V2X communication channel with 6G and DSRC profiles."""

from __future__ import annotations

from dataclasses import dataclass
import heapq
from typing import Callable

import numpy as np

from src.config import NetworkProfileConfig


@dataclass(frozen=True)
class Packet:
    """In-flight V2X packet scheduled for delivery at ``delivery_time``."""

    sender_id: int
    receiver_id: int
    send_time: float
    delivery_time: float
    payload: bytes


PacketHook = Callable[[Packet], Packet | list[Packet] | None]


class V2XChannel:
    """Discrete-event V2X wireless channel with a time-sorted delivery buffer."""

    def __init__(self, profile: NetworkProfileConfig, rng: np.random.Generator) -> None:
        """Initialize channel with a network profile and explicit RNG."""
        self._profile = profile
        self._rng = rng
        self._buffer: list[tuple[float, int, Packet]] = []
        self._order = 0
        self._hook: PacketHook | None = None
        self.sent_count = 0
        self.dropped_count = 0
        self.delivered_count = 0

    def set_hook(self, hook: PacketHook | None) -> None:
        """Register an attacker hook able to drop, modify, or inject packets."""
        self._hook = hook

    def inject(self, packet: Packet) -> None:
        """Insert a packet directly into the time-sorted delivery buffer."""
        heapq.heappush(self._buffer, (packet.delivery_time, self._order, packet))
        self._order += 1

    def send(
        self,
        sender_id: int,
        receiver_id: int,
        send_time: float,
        payload: bytes,
    ) -> bool:
        """Queue a packet after stochastic drop and latency sampling."""
        self.sent_count += 1
        if float(self._rng.random()) < self._profile.packet_loss_prob:
            self.dropped_count += 1
            return False
        lat_ms = float(
            self._rng.uniform(self._profile.latency_min_ms, self._profile.latency_max_ms)
        )
        pkt = Packet(sender_id, receiver_id, send_time, send_time + lat_ms / 1000.0, payload)
        if self._hook is not None:
            result = self._hook(pkt)
            if result is None:
                self.dropped_count += 1
                return False
            packets = result if isinstance(result, list) else [result]
            for item in packets:
                self.inject(item)
            return True
        self.inject(pkt)
        return True

    def receive(self, current_time: float) -> list[Packet]:
        """Pop and return all packets with ``delivery_time <= current_time``."""
        delivered: list[Packet] = []
        while self._buffer and self._buffer[0][0] <= current_time + 1e-12:
            _, _, pkt = heapq.heappop(self._buffer)
            delivered.append(pkt)
        self.delivered_count += len(delivered)
        return delivered
