"""Event dataclass + validation.  The schema has EXACTLY seven fields (docs/protocol.md section 2);
anything else is rejected."""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any, Dict

FIELDS = ("ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id")

ALLOWED_TYPES = (
    "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
    "quota_warning", "locked", "unlock_request", "override_granted",
    # documented extension (docs/protocol.md section 2)
    "tamper", "agent_state",
)
MAX_SUBJECT = 120
_BAD_SUBJECT = re.compile(r"(://|[/\\?#]|[\x00-\x1f\x7f])")


class EventError(ValueError):
    pass


def iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_subject(s: str) -> str:
    """Make a subject safe: strips URL-like content, control chars, truncates."""
    s = (s or "").strip()
    s = s.split("://", 1)[-1]
    s = re.split(r"[/\\?#]", s, maxsplit=1)[0]
    s = re.sub(r"[\x00-\x1f\x7f]", "", s)
    return s[:MAX_SUBJECT]


@dataclass(frozen=True)
class Event:
    ts: str
    device_id: str
    child_id: str
    type: str
    subject: str
    duration_sec: int
    policy_id: int

    def validate(self) -> "Event":
        if self.type not in ALLOWED_TYPES:
            raise EventError(f"type not allowed: {self.type!r}")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", self.ts or ""):
            raise EventError("ts must be RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)")
        if not self.device_id or not self.child_id:
            raise EventError("device_id and child_id are required")
        if not isinstance(self.subject, str) or len(self.subject) > MAX_SUBJECT or _BAD_SUBJECT.search(self.subject):
            raise EventError("subject must be <=120 chars and contain no URL, path, query or control characters")
        if isinstance(self.duration_sec, bool) or not isinstance(self.duration_sec, int) or self.duration_sec < 0:
            raise EventError("duration_sec must be an int >= 0")
        if isinstance(self.policy_id, bool) or not isinstance(self.policy_id, int) or self.policy_id < 0:
            raise EventError("policy_id must be an int >= 0")
        return self

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Event":
        """Strict: rejects any field outside the schema and any missing field."""
        if not isinstance(d, dict):
            raise EventError("event must be an object")
        extra = set(d) - set(FIELDS)
        missing = set(FIELDS) - set(d)
        if extra:
            raise EventError(f"fields outside the schema: {sorted(extra)}")
        if missing:
            raise EventError(f"missing fields: {sorted(missing)}")
        return cls(**{k: d[k] for k in FIELDS}).validate()


class EventFactory:
    """Builds validated events with the identity of this device/child and the current policy id."""

    def __init__(self, device_id: str, child_id: str, now_fn, policy_id_fn) -> None:
        self.device_id = device_id
        self.child_id = child_id
        self._now = now_fn
        self._policy_id = policy_id_fn

    def make(self, type_: str, subject: str = "", duration_sec: int = 0) -> Event:
        return Event(iso_utc(self._now()), self.device_id, self.child_id, type_,
                     clean_subject(subject), max(0, int(duration_sec)), int(self._policy_id() or 0)).validate()
