"""Simulated V2X communication channel with 6G and DSRC profiles.

Models transmission latency, stochastic packet drops, and an explicit
``numpy.random.Generator`` passed by the caller for reproducible channel
behavior without global RNG state.
"""

from __future__ import annotations

from dataclasses import dataclass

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


class V2XChannel:
    """Discrete-event V2X wireless channel supporting 6G and DSRC profiles."""

    def __init__(
        self,
        profile: NetworkProfileConfig,
        rng: np.random.Generator,
    ) -> None:
        """Initialize channel with a network profile and explicit RNG."""
        raise NotImplementedError("V2XChannel initialization is not yet implemented.")

    def send(
        self,
        sender_id: int,
        receiver_id: int,
        send_time: float,
        payload: bytes,
    ) -> bool:
        """Queue a packet for delivery, returning False if dropped."""
        raise NotImplementedError("V2XChannel send is not yet implemented.")

    def receive(self, current_time: float) -> list[Packet]:
        """Pop and return all packets whose delivery time is <= ``current_time``."""
        raise NotImplementedError("V2XChannel receive is not yet implemented.")
