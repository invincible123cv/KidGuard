"""Daily quota, bonus time, schedule override, pause, parent lock and warnings.

Pure logic - no clock, no OS calls - so it is unit-tested with simulated time.
The engine feeds it *active seconds* (session unlocked, user not idle > 5 min, measured with the monotonic
clock) and the trusted local time; the tracker never looks at the OS clock, so a clock change cannot add quota.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import WARNING_MARKS_SECONDS
from .policy import Policy
from . import schedule as sched


@dataclass
class Decision:
    state: str                         # ok | locked_quota | locked_schedule | locked_parent | paused | unmanaged
    lock: bool
    remaining_seconds: Optional[int]   # until the next block; None = no limit in sight
    quota_seconds: int
    used_seconds: int
    limiting: str = ""                 # "quota" | "schedule" | ""  (what will end the session / has ended it)
    next_allowed_local: Optional[datetime] = None
    warnings: List[Tuple[str, int]] = field(default_factory=list)   # (kind, minutes) newly crossed


class UsageTracker:
    def __init__(self, state: Optional[Dict[str, Any]] = None, marks: Tuple[int, ...] = WARNING_MARKS_SECONDS) -> None:
        s = state or {}
        self.marks = tuple(sorted(marks, reverse=True))
        self.day: str = s.get("day", "")
        self.used: float = float(s.get("used", 0.0))
        self.bonus: float = float(s.get("bonus", 0.0))
        self.override_cap: Optional[float] = s.get("override_cap")
        self.group_used: Dict[str, float] = dict(s.get("group_used", {}))
        self.paused_until: float = float(s.get("paused_until", 0.0))
        self.parent_lock: bool = bool(s.get("parent_lock", False))
        self._warned: Set[str] = set(s.get("warned", []))

    # -- persistence ------------------------------------------------------------------------
    def to_state(self) -> Dict[str, Any]:
        return {"day": self.day, "used": self.used, "bonus": self.bonus, "override_cap": self.override_cap,
                "group_used": self.group_used, "paused_until": self.paused_until,
                "parent_lock": self.parent_lock, "warned": sorted(self._warned)}

    # -- day handling ------------------------------------------------------------------------
    def roll_day(self, local_dt: datetime) -> bool:
        key = local_dt.date().isoformat()
        if key == self.day:
            return False
        first_run = self.day == ""
        self.day = key
        self.used = 0.0
        self.bonus = 0.0
        self.override_cap = None
        self.group_used = {}
        self._warned = set()
        return not first_run

    # -- mutations -----------------------------------------------------------------------------
    def add_usage(self, seconds: float) -> None:
        if seconds > 0:
            self.used += seconds

    def add_group_usage(self, group: str, seconds: float) -> None:
        if seconds > 0:
            self.group_used[group] = self.group_used.get(group, 0.0) + seconds

    def add_minutes(self, minutes: int, slot_allowed: bool) -> None:
        extra = max(0, int(minutes)) * 60
        self.bonus += extra
        if not slot_allowed:
            if self.override_cap is not None and self.override_cap > self.used:
                self.override_cap += extra
            else:
                self.override_cap = self.used + extra

    def pause(self, now_epoch: float, minutes: int) -> None:
        self.paused_until = now_epoch + max(0, int(minutes)) * 60

    def resume(self) -> None:
        self.paused_until = 0.0

    def is_paused(self, now_epoch: float) -> bool:
        return now_epoch < self.paused_until

    def group_remaining(self, policy: Policy, group: str) -> Optional[int]:
        b = policy.budget_seconds(group)
        if b is None:
            return None
        return int(b - self.group_used.get(group, 0.0))

    # -- the decision ----------------------------------------------------------------------------
    def evaluate(self, policy: Policy, local_dt: datetime, now_epoch: float, active: bool = True) -> Decision:
        self.roll_day(local_dt)
        quota = policy.quota_seconds(local_dt.weekday()) + int(self.bonus)
        used = int(self.used)
        quota_left = quota - used

        if self.parent_lock:
            return Decision("locked_parent", True, 0, quota, used, "parent")
        if self.is_paused(now_epoch):
            return Decision("paused", False, None, quota, used)

        slot_ok = sched.is_allowed(policy.schedule, local_dt)
        override_left = 0.0
        if self.override_cap is not None:
            override_left = max(0.0, self.override_cap - self.used)

        if not slot_ok and override_left <= 0:
            return Decision("locked_schedule", True, 0, quota, used, "schedule",
                            next_allowed_local=sched.next_allowed_start(policy.schedule, local_dt))
        if quota_left <= 0:
            return Decision("locked_quota", True, 0, quota, used, "quota")

        if slot_ok:
            ub = sched.seconds_until_block(policy.schedule, local_dt)
            sched_left = None if ub is None else ub + override_left
        else:
            sched_left = override_left

        remaining, limiting = float(quota_left), "quota"
        if sched_left is not None and sched_left < remaining:
            remaining, limiting = float(sched_left), "schedule"

        d = Decision("ok", False, int(remaining), quota, used, limiting)
        d.warnings = self._warnings(limiting, remaining) if active else []
        return d

    STALE_SLACK = 30   # seconds: a mark we are already this far past is skipped silently (e.g. 3 min quota -> no "5 min" warning)

    def _warnings(self, kind: str, remaining: float) -> List[Tuple[str, int]]:
        out: List[Tuple[str, int]] = []
        for mark in self.marks:
            tag = f"{kind}:{mark}"
            if remaining <= mark:
                if tag not in self._warned:
                    self._warned.add(tag)
                    if remaining >= mark - self.STALE_SLACK or mark == self.marks[-1]:
                        out.append((kind, mark // 60))
            elif tag in self._warned and remaining > mark + 1:
                self._warned.discard(tag)             # time was added: allow the warning again later
        return out[-1:] if out else out               # only the most urgent mark crossed in this evaluation
