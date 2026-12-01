"""Time helpers (framework-free). All stored datetimes are *naive UTC*."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def utcnow() -> datetime:
    """Current time as a naive UTC datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> datetime:
    """Parse RFC 3339 into naive UTC. Accepts 'Z' or an explicit offset."""
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError("timestamp needs a time zone")
    return dt.astimezone(timezone.utc).replace(tzinfo=None, microsecond=0)


def valid_timezone(name: str) -> bool:
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return False


def local_day(dt_utc: datetime, tz_name: str | None) -> str:
    """Calendar day (YYYY-MM-DD) of a naive-UTC datetime in the given zone (UTC if unknown)."""
    try:
        tz = ZoneInfo(tz_name) if tz_name else timezone.utc
    except (ZoneInfoNotFoundError, ValueError, OSError):
        tz = timezone.utc
    return dt_utc.replace(tzinfo=timezone.utc).astimezone(tz).strftime("%Y-%m-%d")


def retention_cutoff(now: datetime, days: int = 90) -> datetime:
    """Anything strictly older than this instant must be deleted."""
    if days < 1:
        raise ValueError("retention must be at least 1 day")
    return now - timedelta(days=days)


def retention_cutoff_day(now: datetime, days: int = 90) -> str:
    return retention_cutoff(now, days).strftime("%Y-%m-%d")
