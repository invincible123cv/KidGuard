"""Policy model, validation, canonical JSON and HMAC verification (docs/protocol.md section 1)."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import tzinfo, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from .config import DEFAULT_OFFLINE_EXPIRY_DAYS

CATEGORIES = ("education", "entertainment", "social", "games", "age_inappropriate", "uncategorised")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


class PolicyError(ValueError):
    pass


class PolicySignatureError(PolicyError):
    pass


def canonical(obj: Dict[str, Any], drop: Tuple[str, ...] = ("hmac",)) -> str:
    body = {k: v for k, v in obj.items() if k not in drop}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign(obj: Dict[str, Any], key: bytes, field_name: str = "hmac") -> str:
    return hmac.new(key, canonical(obj, (field_name,)).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(obj: Dict[str, Any], key: bytes, field_name: str = "hmac") -> bool:
    given = obj.get(field_name)
    if not isinstance(given, str):
        return False
    return hmac.compare_digest(given.lower(), sign(obj, key, field_name))


def normalize_domain(d: str) -> str:
    d = (d or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    return d


@dataclass(frozen=True)
class AppRule:
    name: str
    sha256: Tuple[str, ...]
    exe_names: Tuple[str, ...]
    action: str           # block | allow
    group: Optional[str]
    reason: str


@dataclass(frozen=True)
class DomainRule:
    domain: str
    action: str
    reason: str


@dataclass(frozen=True)
class Policy:
    version: int
    child_id: str
    issued_at: str
    timezone: str
    weekday_minutes: int
    weekend_minutes: int
    schedule: Tuple[str, ...]
    app_rules: Tuple[AppRule, ...]
    app_budgets: Tuple[Tuple[str, int], ...]
    domain_rules: Tuple[DomainRule, ...]
    categories: Dict[str, str]
    exempt_domains: Tuple[str, ...]
    safesearch: bool
    block_doh: bool
    offline_expiry_days: int
    set_by: str
    raw: Dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def tz(self) -> tzinfo:
        try:
            return ZoneInfo(self.timezone)
        except Exception:                       # tzdata missing on Windows: fall back to the system offset
            off = -(__import__("time").timezone if not __import__("time").localtime().tm_isdst
                    else __import__("time").altzone)
            return timezone(timedelta(seconds=off))

    def quota_seconds(self, weekday_index: int) -> int:
        return (self.weekend_minutes if weekday_index >= 5 else self.weekday_minutes) * 60

    def budget_seconds(self, group: str) -> Optional[int]:
        for g, m in self.app_budgets:
            if g == group:
                return m * 60
        return None


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise PolicyError(msg)


def _is_int(v: Any, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def parse_policy(d: Dict[str, Any]) -> Policy:
    """Validate the schema strictly and build an immutable Policy."""
    _need(isinstance(d, dict), "policy must be an object")
    _need(_is_int(d.get("version"), 1, 2**31 - 1), "version must be a positive int")
    _need(isinstance(d.get("child_id"), str) and d["child_id"], "child_id required")
    _need(isinstance(d.get("issued_at"), str), "issued_at required")
    tzname = d.get("timezone", "UTC")
    _need(isinstance(tzname, str) and 0 < len(tzname) <= 64, "timezone invalid")
    q = d.get("quota")
    _need(isinstance(q, dict) and _is_int(q.get("weekday_minutes"), 0, 1440) and _is_int(q.get("weekend_minutes"), 0, 1440),
          "quota.weekday_minutes / weekend_minutes must be ints 0..1440")
    sch = d.get("schedule")
    _need(isinstance(sch, list) and len(sch) == 7 and all(isinstance(r, str) and re.fullmatch(r"[01]{48}", r) for r in sch),
          "schedule must be 7 strings of 48 characters 0/1")

    rules: List[AppRule] = []
    for r in d.get("app_rules", []):
        _need(isinstance(r, dict), "app_rules entries must be objects")
        _need(isinstance(r.get("name"), str) and 1 <= len(r["name"]) <= 60, "app rule name 1..60 chars")
        shas = r.get("sha256", [])
        _need(isinstance(shas, list) and len(shas) <= 20 and all(isinstance(s, str) and _HEX64.match(s.lower()) for s in shas),
              "app rule sha256 must be a list of <=20 64-hex strings")
        names = r.get("exe_names", [])
        _need(isinstance(names, list) and len(names) <= 10 and all(isinstance(s, str) and 0 < len(s) <= 128 for s in names),
              "app rule exe_names invalid")
        _need(r.get("action") in ("block", "allow"), "app rule action must be block|allow")
        grp = r.get("group")
        _need(grp is None or (isinstance(grp, str) and 0 < len(grp) <= 40), "app rule group invalid")
        reason = r.get("reason", "")
        _need(isinstance(reason, str) and len(reason) <= 120, "app rule reason too long")
        _need(shas or names, "app rule needs sha256 or exe_names")
        rules.append(AppRule(r["name"], tuple(s.lower() for s in shas), tuple(s.lower() for s in names),
                             r["action"], grp, reason))
    budgets: List[Tuple[str, int]] = []
    for b in d.get("app_budgets", []):
        _need(isinstance(b, dict) and isinstance(b.get("group"), str) and _is_int(b.get("minutes"), 0, 1440),
              "app_budgets entries need group + minutes")
        budgets.append((b["group"], b["minutes"]))
    drules: List[DomainRule] = []
    for r in d.get("domain_rules", []):
        _need(isinstance(r, dict) and isinstance(r.get("domain"), str), "domain_rules entries need a domain")
        dom = normalize_domain(r["domain"])
        _need(bool(_DOMAIN.match(dom)), f"invalid domain {dom!r}")
        _need(r.get("action") in ("block", "allow"), "domain rule action must be block|allow")
        reason = r.get("reason", "")
        _need(isinstance(reason, str) and len(reason) <= 120, "domain rule reason too long")
        drules.append(DomainRule(dom, r["action"], reason))
    cats = d.get("categories", {})
    _need(isinstance(cats, dict) and all(k in CATEGORIES and v in ("allow", "block") for k, v in cats.items()),
          "categories must map the 6 fixed categories to allow|block")
    cats = {c: cats.get(c, "allow") for c in CATEGORIES}
    ex = d.get("exempt_domains", [])
    _need(isinstance(ex, list) and all(isinstance(x, str) for x in ex), "exempt_domains must be a list of strings")
    ex_n = tuple(normalize_domain(x) for x in ex)
    _need(isinstance(d.get("safesearch", True), bool) and isinstance(d.get("block_doh", True), bool), "safesearch/block_doh must be booleans")
    oed = d.get("offline_expiry_days", DEFAULT_OFFLINE_EXPIRY_DAYS)
    _need(_is_int(oed, 1, 60), "offline_expiry_days must be 1..60")
    set_by = d.get("set_by", "")
    _need(isinstance(set_by, str) and len(set_by) <= 80, "set_by too long")
    _no_floats(d)
    return Policy(
        version=d["version"], child_id=d["child_id"], issued_at=d["issued_at"], timezone=tzname,
        weekday_minutes=q["weekday_minutes"], weekend_minutes=q["weekend_minutes"], schedule=tuple(sch),
        app_rules=tuple(rules), app_budgets=tuple(budgets), domain_rules=tuple(drules), categories=cats,
        exempt_domains=ex_n, safesearch=d.get("safesearch", True), block_doh=d.get("block_doh", True),
        offline_expiry_days=oed, set_by=set_by, raw=dict(d))


def _no_floats(o: Any) -> None:
    if isinstance(o, float):
        raise PolicyError("floats are not allowed in a policy")
    if isinstance(o, dict):
        for v in o.values():
            _no_floats(v)
    elif isinstance(o, list):
        for v in o:
            _no_floats(v)


def load_verified(d: Dict[str, Any], key: bytes, expected_child_id: Optional[str] = None,
                  current_version: int = 0) -> Policy:
    """The full acceptance test for a policy received from the network.
    Raises PolicySignatureError / PolicyError; the caller keeps the previous good policy."""
    if not verify_signature(d, key):
        raise PolicySignatureError("bad HMAC")
    pol = parse_policy(d)
    if expected_child_id and pol.child_id != expected_child_id:
        raise PolicyError("policy is for a different child")
    if pol.version < current_version:
        raise PolicyError(f"policy version {pol.version} is older than {current_version} (rollback refused)")
    return pol


def default_local_policy(child_id: str = "local") -> Dict[str, Any]:
    return {
        "version": 1, "child_id": child_id, "issued_at": "2026-01-01T00:00:00Z", "timezone": "UTC",
        "quota": {"weekday_minutes": 120, "weekend_minutes": 180},
        "schedule": ["1" * 48] * 7, "app_rules": [], "app_budgets": [], "domain_rules": [],
        "categories": {"education": "allow", "entertainment": "allow", "social": "block", "games": "block",
                       "age_inappropriate": "block", "uncategorised": "allow"},
        "exempt_domains": [], "safesearch": True, "block_doh": True, "offline_expiry_days": 14, "set_by": "local file",
    }
