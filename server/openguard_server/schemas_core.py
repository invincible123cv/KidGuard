"""Wire schemas (pydantic only, no web framework): events, enroll, heartbeat, policy.

All models forbid unknown fields and use strict types (so floats are rejected where
the contract says integers). See docs/protocol.md.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .timeutil import ISO_RE, parse_iso, valid_timezone

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")

CORE_EVENT_TYPES = ("app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
                    "quota_warning", "locked", "unlock_request", "override_granted")
EXTENSION_EVENT_TYPES = ("tamper", "agent_state")
EVENT_TYPES = CORE_EVENT_TYPES + EXTENSION_EVENT_TYPES
TAMPER_SUBJECTS = {"clock_backward", "clock_forward", "server_time_mismatch", "dns_changed",
                   "tray_missing", "policy_rejected", "service_killed"}
AGENT_STATE_SUBJECTS = {"start", "stop", "uninstall", "unenrolled", "offline_expired", "offline_recovered"}

CATEGORIES = ("education", "entertainment", "social", "games", "age_inappropriate", "uncategorised")
ACTIONS = ("block", "allow")
DEVICE_STATES = ("ok", "locked_quota", "locked_schedule", "locked_parent", "paused",
                 "unmanaged", "offline_expired")
COMMANDS = ("lock", "unlock", "add_minutes", "pause", "resume", "policy_changed", "wipe_cache", "revoke")

STRICT = ConfigDict(extra="forbid", strict=True)


def is_uuid(v: str) -> bool:
    return isinstance(v, str) and bool(UUID_RE.match(v))


def normalize_host(value: str) -> str:
    """Lower-case a host/domain, strip a leading '*.' / '.' and a trailing '.'; reject URLs."""
    v = value.strip().lower()
    if v.startswith("*."):
        v = v[2:]
    v = v.strip(".")
    if "://" in v or "/" in v or "?" in v or ":" in v or " " in v or "@" in v:
        raise ValueError("expected a bare domain name, not a URL")
    if not HOST_RE.match(v):
        raise ValueError("invalid domain name")
    return v


# ------------------------------------------------------------------- events --
SUBJECT_MAX = 120
_QUOTA_WARN = re.compile(r"^(\d{1,3}|schedule:\d{1,3})$")
_LOCKED = re.compile(r"^(quota|schedule|parent|app_budget:.{1,60})$")
_OVERRIDE = re.compile(r"^(add_minutes:\d{1,3}|unlock|pause:\d{1,3}|resume)$")


def validate_subject(value: str) -> str:
    """Generic rules: no URLs, paths, query strings or control characters."""
    if not value or not value.strip():
        raise ValueError("subject must not be empty")
    if len(value) > SUBJECT_MAX:
        raise ValueError("subject too long")
    if "://" in value or "/" in value or "\\" in value or "?" in value:
        raise ValueError("subject must not contain URLs or paths")
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        raise ValueError("subject must not contain control characters")
    return value


class Event(BaseModel):
    """Exactly seven fields. Anything else -> validation error (HTTP 422)."""
    model_config = STRICT

    ts: str
    device_id: str
    child_id: str
    type: str
    subject: str
    duration_sec: int = Field(ge=0, le=7 * 86400)
    policy_id: int = Field(ge=0, le=2 ** 31 - 1)

    @field_validator("ts")
    @classmethod
    def _ts(cls, v: str) -> str:
        if not ISO_RE.match(v):
            raise ValueError("ts must be RFC 3339 UTC like 2026-11-27T09:00:00Z")
        parse_iso(v)
        return v

    @field_validator("device_id", "child_id")
    @classmethod
    def _ids(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("must be a lower-case UUID")
        return v

    @field_validator("type")
    @classmethod
    def _type(cls, v: str) -> str:
        if v not in EVENT_TYPES:
            raise ValueError("unknown event type")
        return v

    @model_validator(mode="after")
    def _subject_for_type(self) -> "Event":
        s = validate_subject(self.subject)
        t = self.type
        if t in ("domain_query", "blocked_domain"):
            if not HOST_RE.match(s.lower()):
                raise ValueError("subject must be a bare host name")
        elif t == "quota_warning":
            if not _QUOTA_WARN.match(s):
                raise ValueError("quota_warning subject must be minutes or schedule:minutes")
        elif t == "locked":
            if not _LOCKED.match(s):
                raise ValueError("invalid locked subject")
        elif t == "unlock_request":
            if s != "more_time" and not (s.startswith("domain:") and HOST_RE.match(s[7:].lower())):
                raise ValueError("unlock_request subject must be more_time or domain:<host>")
        elif t == "override_granted":
            if not _OVERRIDE.match(s):
                raise ValueError("invalid override_granted subject")
        elif t == "tamper":
            if s not in TAMPER_SUBJECTS:
                raise ValueError("unknown tamper subject")
        elif t == "agent_state":
            if s not in AGENT_STATE_SUBJECTS:
                raise ValueError("unknown agent_state subject")
        return self


class EventBatch(BaseModel):
    model_config = STRICT

    batch_id: str
    events: list[Event] = Field(min_length=1, max_length=500)

    @field_validator("batch_id")
    @classmethod
    def _bid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("batch_id must be a lower-case UUID")
        return v


# --------------------------------------------------------- enroll/heartbeat --
class EnrollRequest(BaseModel):
    model_config = STRICT

    code: str = Field(min_length=4, max_length=20)
    fingerprint: str = Field(min_length=8, max_length=128)
    hostname: str = Field(min_length=1, max_length=100)
    os: str = Field(min_length=1, max_length=100)
    agent_version: str = Field(min_length=1, max_length=20)


class RefreshRequest(BaseModel):
    model_config = STRICT

    device_id: str
    refresh_token: str = Field(min_length=20, max_length=128)

    @field_validator("device_id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("device_id must be a UUID")
        return v


class HeartbeatRequest(BaseModel):
    model_config = STRICT

    agent_version: str = Field(min_length=1, max_length=20)
    policy_version: int = Field(ge=0, le=2 ** 31 - 1)
    state: Literal["ok", "locked_quota", "locked_schedule", "locked_parent", "paused",
                   "unmanaged", "offline_expired"]
    used_seconds_today: int = Field(ge=0, le=7 * 86400)
    remaining_seconds: Optional[int] = Field(default=None, ge=-86400, le=7 * 86400)
    agent_time: str
    clock_suspect: bool = False
    acked_commands: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("agent_time")
    @classmethod
    def _t(cls, v: str) -> str:
        if not ISO_RE.match(v):
            raise ValueError("agent_time must be RFC 3339 UTC")
        parse_iso(v)
        return v

    @field_validator("acked_commands")
    @classmethod
    def _acks(cls, v: list[str]) -> list[str]:
        if not all(UUID_RE.match(x) for x in v):
            raise ValueError("acked_commands must be UUIDs")
        return v


class UninstallAuthorize(BaseModel):
    model_config = STRICT

    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    totp: Optional[str] = Field(default=None, max_length=10)


# ------------------------------------------------------------------- policy --
class AppRule(BaseModel):
    model_config = STRICT

    name: str = Field(min_length=1, max_length=60)
    sha256: list[str] = Field(default_factory=list, max_length=20)
    exe_names: list[str] = Field(default_factory=list, max_length=10)
    action: Literal["block", "allow"]
    group: Optional[str] = Field(default=None, max_length=40)
    reason: str = Field(default="", max_length=120)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v or any(unicodedata.category(c).startswith("C") for c in v):
            raise ValueError("invalid app name")
        return v

    @field_validator("sha256")
    @classmethod
    def _sha(cls, v: list[str]) -> list[str]:
        out = [x.strip().lower() for x in v]
        if not all(SHA256_RE.match(x) for x in out):
            raise ValueError("sha256 must be 64 hex characters")
        return out

    @field_validator("exe_names")
    @classmethod
    def _exe(cls, v: list[str]) -> list[str]:
        out = [x.strip().lower() for x in v]
        for x in out:
            if not x or "/" in x or "\\" in x or len(x) > 100:
                raise ValueError("exe name must be a bare file name")
        return out

    @field_validator("group")
    @classmethod
    def _group(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.strip().lower()
        if not v:
            return None
        if not re.match(r"^[a-z0-9_-]{1,40}$", v):
            raise ValueError("group may contain letters, digits, - and _")
        return v

    @model_validator(mode="after")
    def _needs_match(self) -> "AppRule":
        if not self.sha256 and not self.exe_names:
            raise ValueError("an app rule needs a sha256 or an exe name")
        return self


class AppBudget(BaseModel):
    model_config = STRICT

    group: str = Field(min_length=1, max_length=40)
    minutes: int = Field(ge=0, le=1440)

    @field_validator("group")
    @classmethod
    def _g(cls, v: str) -> str:
        v = v.strip().lower()
        if not re.match(r"^[a-z0-9_-]{1,40}$", v):
            raise ValueError("group may contain letters, digits, - and _")
        return v


class DomainRule(BaseModel):
    model_config = STRICT

    domain: str
    action: Literal["block", "allow"]
    reason: str = Field(default="", max_length=120)

    @field_validator("domain")
    @classmethod
    def _d(cls, v: str) -> str:
        return normalize_host(v)


class Quota(BaseModel):
    model_config = STRICT

    weekday_minutes: int = Field(ge=0, le=1440)
    weekend_minutes: int = Field(ge=0, le=1440)


class PolicyEditable(BaseModel):
    """Everything a parent may edit. The server adds version/child_id/issued_at/set_by."""
    model_config = STRICT

    timezone: str = Field(max_length=64)
    quota: Quota
    schedule: list[str] = Field(min_length=7, max_length=7)
    app_rules: list[AppRule] = Field(default_factory=list, max_length=200)
    app_budgets: list[AppBudget] = Field(default_factory=list, max_length=50)
    domain_rules: list[DomainRule] = Field(default_factory=list, max_length=2000)
    categories: dict[str, Literal["allow", "block"]]
    exempt_domains: list[str] = Field(default_factory=list, max_length=500)
    safesearch: bool = True
    block_doh: bool = True
    offline_expiry_days: int = Field(default=14, ge=1, le=60)

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        if not valid_timezone(v):
            raise ValueError("unknown IANA time zone")
        return v

    @field_validator("schedule")
    @classmethod
    def _sched(cls, v: list[str]) -> list[str]:
        for row in v:
            if len(row) != 48 or set(row) - {"0", "1"}:
                raise ValueError("each schedule row must be 48 characters of 0/1")
        return v

    @field_validator("categories")
    @classmethod
    def _cats(cls, v: dict) -> dict:
        if set(v) != set(CATEGORIES):
            raise ValueError("categories must contain exactly: " + ", ".join(CATEGORIES))
        return v

    @field_validator("exempt_domains")
    @classmethod
    def _ex(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for d in v:
            nd = normalize_host(d)
            if nd not in out:
                out.append(nd)
        return out

    @model_validator(mode="after")
    def _unique_budget_groups(self) -> "PolicyEditable":
        groups = [b.group for b in self.app_budgets]
        if len(groups) != len(set(groups)):
            raise ValueError("duplicate app budget group")
        return self


class Policy(PolicyEditable):
    """A complete policy as stored (without hmac) and sent to the agent (hmac added by signing)."""
    version: int = Field(ge=1, le=2 ** 31 - 1)
    child_id: str
    issued_at: str
    set_by: str = Field(max_length=80)

    @field_validator("child_id")
    @classmethod
    def _cid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("child_id must be a UUID")
        return v

    @field_validator("issued_at")
    @classmethod
    def _iss(cls, v: str) -> str:
        if not ISO_RE.match(v):
            raise ValueError("issued_at must be RFC 3339 UTC")
        return v


def schedule_all(ch: str = "1") -> list[str]:
    return [ch * 48 for _ in range(7)]


def builtin_default_editable(timezone_name: str = "Asia/Ho_Chi_Minh") -> dict:
    """Safe built-in profile used when data/default_profile_6_11.json is missing."""
    school = "0" * 14 + "1" * 28 + "0" * 6      # 07:00-21:00
    weekend = "0" * 14 + "1" * 30 + "0" * 4      # 07:00-22:00
    return {
        "timezone": timezone_name,
        "quota": {"weekday_minutes": 120, "weekend_minutes": 180},
        "schedule": [school] * 5 + [weekend] * 2,
        "app_rules": [],
        "app_budgets": [],
        "domain_rules": [],
        "categories": {"education": "allow", "entertainment": "allow", "social": "block",
                       "games": "block", "age_inappropriate": "block", "uncategorised": "allow"},
        "exempt_domains": [],
        "safesearch": True,
        "block_doh": True,
        "offline_expiry_days": 14,
    }
