"""Rule-based Intrusion Detection System (IDS) running at the leader/RSU.

Sensor Model:
    Each follower vehicle ``i`` (``1..n_followers``) is equipped with an
    on-board forward-looking radar that measures the true bumper-to-bumper
    gap ``gap_i`` and relative speed ``rel_speed_i`` to its immediate
    predecessor ``i - 1``. The centralized IDS at the leader/RSU has read
    access to these on-board radar gap measurements along with per-step V2X
    beacon accept/reject verification results and accepted ``Beacon`` payloads.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass

from src.beacon import Beacon
from src.config import IDSConfig
from src.security import RejectReason

_CRYPTO_REJECTS = frozenset(
    {RejectReason.BAD_SIG, RejectReason.BAD_CERT, RejectReason.REVOKED}
)
_REPLAY_REJECTS = frozenset({RejectReason.STALE, RejectReason.REPLAY_SEQ})


@dataclass(frozen=True)
class Alert:
    """Structured alert emitted when an IDS rule triggers."""

    time: float
    vehicle_id: int
    rule_name: str
    severity: float


IDSAlert = Alert


@dataclass(frozen=True)
class BeaconObservation:
    """Per-packet verification outcome and optional decoded beacon fed to the IDS."""

    sender_id: int
    arrival_time: float
    accepted: bool
    beacon: Beacon | None = None
    reject_reason: RejectReason | None = None


class RuleBasedIDS:
    """Stateful 6-rule IDS engine (detection only; no trust states or fallback)."""

    def __init__(
        self,
        config: IDSConfig,
        *,
        vehicle_length: float = 4.5,
        beacon_period: float = 0.1,
        n_followers: int = 5,
        monitored_vehicles: Sequence[int] | None = None,
    ) -> None:
        """Initialize rule thresholds and per-sender tracking state."""
        self._cfg = config
        self._vehicle_length = vehicle_length
        self._beacon_period = beacon_period
        self._n_followers = n_followers
        self._monitored: tuple[int, ...] = (
            tuple(monitored_vehicles)
            if monitored_vehicles is not None
            else tuple(range(n_followers))
        )
        self._last_beacon: dict[int, Beacon] = {}
        self._last_seen: dict[int, float] = {vid: 0.0 for vid in self._monitored}
        self._last_silence_alert: dict[int, float] = {}
        self._arrival_windows: dict[int, deque[float]] = defaultdict(deque)

    def _check_crypto_and_replay(
        self,
        t: float,
        observations: Sequence[BeaconObservation],
    ) -> list[Alert]:
        """Rules 1 & 2: flag cryptographic verification and replay/stale rejections."""
        crypto_counts: Counter[int] = Counter()
        replay_counts: Counter[int] = Counter()
        for obs in observations:
            if obs.accepted or obs.reject_reason is None:
                continue
            if obs.reject_reason in _CRYPTO_REJECTS:
                crypto_counts[obs.sender_id] += 1
            elif obs.reject_reason in _REPLAY_REJECTS:
                replay_counts[obs.sender_id] += 1

        alerts: list[Alert] = []
        for vid, count in crypto_counts.items():
            if count >= self._cfg.crypto_reject_threshold:
                alerts.append(Alert(t, vid, "crypto_reject", float(count)))
        for vid, count in replay_counts.items():
            if count >= self._cfg.replay_reject_threshold:
                alerts.append(Alert(t, vid, "replay", float(count)))
        return alerts

    def _check_rate_anomaly(
        self,
        t: float,
        observations: Sequence[BeaconObservation],
    ) -> list[Alert]:
        """Rule 6: flag senders exceeding ``max_beacons_in_window`` in ``rate_window_s``."""
        alerts: list[Alert] = []
        flagged: set[int] = set()
        for obs in observations:
            win = self._arrival_windows[obs.sender_id]
            win.append(obs.arrival_time)
            cutoff = obs.arrival_time - self._cfg.rate_window_s
            while win and win[0] < cutoff - 1e-12:
                win.popleft()
            if len(win) > self._cfg.max_beacons_in_window and obs.sender_id not in flagged:
                flagged.add(obs.sender_id)
                alerts.append(Alert(t, obs.sender_id, "rate_anomaly", float(len(win))))
        return alerts

    def _check_physical_plausibility(
        self,
        t: float,
        obs: BeaconObservation,
    ) -> Alert | None:
        """Rule 3: flag implausible implied accel or position jump vs speed*dt."""
        beacon = obs.beacon
        if beacon is None or not obs.accepted:
            return None
        prev = self._last_beacon.get(beacon.sender_id)
        if prev is None:
            return None
        dt_b = beacon.timestamp - prev.timestamp
        if dt_b <= 0.0:
            return None

        implied_accel = abs(beacon.speed - prev.speed) / dt_b
        if implied_accel > self._cfg.max_implied_accel:
            return Alert(t, beacon.sender_id, "physical_plausibility", implied_accel)

        dx = beacon.position - prev.position
        max_dx = max(abs(prev.speed), abs(beacon.speed)) * dt_b + self._cfg.max_pos_error
        if dx < -self._cfg.max_pos_error or abs(dx) > max_dx:
            return Alert(t, beacon.sender_id, "physical_plausibility", abs(dx))
        return None

    def _estimated_pos(self, vid: int, t: float) -> float | None:
        """Propagate latest accepted beacon position to time ``t`` to align async links."""
        b = self._last_beacon.get(vid)
        if b is None:
            return None
        dt_age = max(0.0, t - b.timestamp)
        return b.position + b.speed * dt_age + 0.5 * b.accel * dt_age * dt_age

    def _check_cross_check(
        self,
        t: float,
        sender_id: int,
        radar_gaps: dict[int, float],
    ) -> list[Alert]:
        """Rule 4: compare beacon-derived gap against on-board radar gap."""
        alerts: list[Alert] = []
        for follower_id in (sender_id, sender_id + 1):
            if follower_id not in radar_gaps:
                continue
            p_lead = self._estimated_pos(follower_id - 1, t)
            p_foll = self._estimated_pos(follower_id, t)
            if p_lead is None or p_foll is None:
                continue
            reported_gap = p_lead - p_foll - self._vehicle_length
            diff = abs(reported_gap - radar_gaps[follower_id])
            if diff > self._cfg.max_gap_mismatch:
                alerts.append(Alert(t, sender_id, "cross_check", diff))
        return alerts

    def _check_silence(self, t: float) -> list[Alert]:
        """Rule 5: flag vehicles silent for more than ``silence_periods`` periods."""
        timeout = self._cfg.silence_periods * self._beacon_period
        alerts: list[Alert] = []
        for vid in self._monitored:
            silent_for = t - self._last_seen.get(vid, 0.0)
            if silent_for > timeout + 1e-9:
                last_alert = self._last_silence_alert.get(vid, -float("inf"))
                if t - last_alert >= self._beacon_period - 1e-9:
                    self._last_silence_alert[vid] = t
                    alerts.append(Alert(t, vid, "silence", silent_for))
        return alerts

    def step(
        self,
        t: float,
        observations: Sequence[BeaconObservation],
        radar_gaps: dict[int, float],
    ) -> list[Alert]:
        """Evaluate all 6 IDS rules for simulation step ``t``."""
        alerts = self._check_crypto_and_replay(t, observations)
        alerts.extend(self._check_rate_anomaly(t, observations))

        updated_senders: set[int] = set()
        for obs in observations:
            if not obs.accepted or obs.beacon is None:
                continue
            self._last_seen[obs.sender_id] = max(
                self._last_seen.get(obs.sender_id, 0.0), obs.arrival_time
            )
            phys_alert = self._check_physical_plausibility(t, obs)
            if phys_alert is not None:
                alerts.append(phys_alert)
            self._last_beacon[obs.sender_id] = obs.beacon
            updated_senders.add(obs.sender_id)

        for sid in sorted(updated_senders):
            alerts.extend(self._check_cross_check(t, sid, radar_gaps))

        alerts.extend(self._check_silence(t))
        return alerts


IDS = RuleBasedIDS
