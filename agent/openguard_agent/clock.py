"""Trusted clock (report M6).

Elapsed time is measured ONLY with the monotonic clock.  Wall-clock time is read separately and compared:

    trusted_now = anchor_wall + (monotonic_now - anchor_monotonic)

Day rollover, quota day and schedule slots are evaluated on ``trusted_now`` - so moving the OS clock
backward or forward cannot reset the day, re-open a schedule slot or increase the remaining quota.
A jump produces a tamper record (``clock_backward`` / ``clock_forward``) and sets ``suspect``.
Every heartbeat the server time is fed in (``sync_server``); the server is authoritative.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
from typing import Callable, Optional

from .config import CLOCK_TOLERANCE_SECONDS, SERVER_DRIFT_SECONDS

SLEW_PPM = 200e-6   # the trusted clock may follow a *consistent* OS clock by at most 200 ppm (stops "creeping" attacks)


@dataclass
class TamperRecord:
    kind: str            # clock_backward | clock_forward | server_time_mismatch
    magnitude: int       # seconds


class TrustedClock:
    def __init__(self,
                 wall: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic,
                 persisted_last: Optional[float] = None,
                 tolerance: float = CLOCK_TOLERANCE_SECONDS,
                 server_threshold: float = SERVER_DRIFT_SECONDS) -> None:
        self._wall = wall
        self._mono = mono
        self.tolerance = tolerance
        self.server_threshold = server_threshold
        w = wall()
        # after a reboot the monotonic clock restarted: never start *earlier* than the last time we trusted
        self._anchor_wall = max(w, persisted_last) if persisted_last else w
        self._anchor_mono = mono()
        self._last_obs_mono = self._anchor_mono
        self.suspect = False
        self._reported_drift: Optional[float] = None

    # -- reading ---------------------------------------------------------------------------
    def now(self) -> float:
        """Trusted epoch seconds."""
        return self._anchor_wall + (self._mono() - self._anchor_mono)

    def monotonic(self) -> float:
        return self._mono()

    def now_dt(self, tz: tzinfo = timezone.utc) -> datetime:
        return datetime.fromtimestamp(self.now(), tz)

    def os_wall(self) -> float:
        return self._wall()

    def drift(self) -> float:
        """OS wall clock minus trusted clock (negative = OS clock was set back)."""
        return self._wall() - self.now()

    # -- observation (called every tick) -----------------------------------------------------
    def observe(self) -> Optional[TamperRecord]:
        mono = self._mono()
        elapsed = max(0.0, mono - self._last_obs_mono)
        self._last_obs_mono = mono
        d = self.drift()
        if abs(d) <= self.tolerance:
            if self.suspect:                       # OS clock came back in line with the trusted one
                self.suspect = False
                self._reported_drift = None
            else:                                  # follow a consistent OS clock slowly (oscillator differences)
                limit = SLEW_PPM * elapsed
                self._anchor_wall += max(-limit, min(limit, d))
            return None
        self.suspect = True
        if self._reported_drift is None or abs(d - self._reported_drift) > self.tolerance:
            self._reported_drift = d
            return TamperRecord("clock_backward" if d < 0 else "clock_forward", int(abs(d)))
        return None

    # -- server time (every heartbeat) ---------------------------------------------------------
    def sync_server(self, server_epoch: float, rtt: float = 0.0) -> Optional[TamperRecord]:
        """Feed the server time.  Returns a tamper record when the mismatch is large; re-anchors to the server then."""
        target = server_epoch + max(0.0, rtt) / 2.0
        d = target - self.now()
        if abs(d) > self.server_threshold:
            self._anchor_wall = target
            self._anchor_mono = self._mono()
            self._last_obs_mono = self._anchor_mono
            return TamperRecord("server_time_mismatch", int(abs(d)))
        return None

    def snapshot(self) -> float:
        """Value to persist so a reboot cannot move us backwards."""
        return self.now()
