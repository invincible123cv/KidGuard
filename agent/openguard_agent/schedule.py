"""Weekly schedule: 7 x 48 matrix of 30-minute slots (Monday = row 0).  '1' = allowed, '0' = blocked.

All arithmetic is done in the policy's local time zone with *wall-clock* semantics, which is exactly what a
parent means by "no computer after 21:00" - also across daylight-saving changes.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional, Sequence

SLOT_MINUTES = 30
SLOTS_PER_DAY = 48


def slot_index(local_dt: datetime) -> int:
    return local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)


def is_allowed(schedule: Sequence[str], local_dt: datetime) -> bool:
    return schedule[local_dt.weekday()][slot_index(local_dt)] == "1"


def _slot_start(local_dt: datetime) -> datetime:
    return local_dt.replace(minute=0 if local_dt.minute < 30 else 30, second=0, microsecond=0)


def _real_seconds(a: datetime, b: datetime) -> float:
    return (b.astimezone(timezone.utc) - a.astimezone(timezone.utc)).total_seconds()


def seconds_until_state_change(schedule: Sequence[str], local_dt: datetime) -> Optional[float]:
    """Real seconds until the allowed/blocked state flips (None if it never flips within 8 days)."""
    cur = is_allowed(schedule, local_dt)
    boundary = _slot_start(local_dt)
    for _ in range(SLOTS_PER_DAY * 8):
        boundary = boundary + timedelta(minutes=SLOT_MINUTES)      # same tzinfo => wall-clock arithmetic
        if is_allowed(schedule, boundary) != cur:
            return max(0.0, _real_seconds(local_dt, boundary))
    return None


def seconds_until_block(schedule: Sequence[str], local_dt: datetime) -> Optional[float]:
    """If currently allowed: seconds until the next blocked slot; None if there is none.  If blocked: 0."""
    if not is_allowed(schedule, local_dt):
        return 0.0
    return seconds_until_state_change(schedule, local_dt)


def next_allowed_start(schedule: Sequence[str], local_dt: datetime) -> Optional[datetime]:
    """Wall-clock start of the next allowed slot (for the child-facing message 'you can use the computer again at ...')."""
    if is_allowed(schedule, local_dt):
        return local_dt
    boundary = _slot_start(local_dt)
    for _ in range(SLOTS_PER_DAY * 8):
        boundary = boundary + timedelta(minutes=SLOT_MINUTES)
        if is_allowed(schedule, boundary):
            return boundary
    return None


def all_allowed() -> list:
    return ["1" * SLOTS_PER_DAY] * 7
