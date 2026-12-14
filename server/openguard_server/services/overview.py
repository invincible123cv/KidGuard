"""Read-only numbers for the dashboard overview, the reports page and the child's page.
Everything here is derived from data that already exists (policy, usage roll-ups); nothing is stored and no rule is changed.
Framework-free so it can be unit-tested without FastAPI."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..filters import fmt_dur, group_label, group_tone
from ..policy_eval import schedule_ranges

LOW_SECONDS = 10 * 60          # "Sắp hết" threshold (the agent warns at 10, 5 and 1 minutes)

def group_icon(tone: str) -> str:
    return {"game": "game", "study": "study", "fun": "fun"}.get(tone, "apps")


def rule_group_index(app_rules: Iterable[Mapping]) -> dict[str, str]:
    """Lower-cased rule name / exe name -> group, for rules that have a group."""
    idx: dict[str, str] = {}
    for r in app_rules or ():
        g = r.get("group")
        if not g:
            continue
        for key in [r.get("name", "")] + list(r.get("exe_names") or []):
            if key:
                idx[key.lower()] = g
                idx.setdefault(key.lower().removesuffix(".exe"), g)
    return idx


def group_of(subject: str, index: Mapping[str, str]) -> str | None:
    s = (subject or "").lower()
    return index.get(s) or index.get(s.removesuffix(".exe"))


def _local(now_utc: datetime, tz_name: str | None) -> datetime:
    try:
        tz = ZoneInfo(tz_name) if tz_name else timezone.utc
    except (ZoneInfoNotFoundError, ValueError, OSError):
        tz = timezone.utc
    return now_utc.replace(tzinfo=timezone.utc).astimezone(tz)


def today_overview(content: Mapping | None, roll_today: Iterable[Mapping], now_utc: datetime,
                   remaining_seconds: int | None = None) -> dict:
    """What 'today' looks like under the current rules: quota, allowed ranges, open/closed now, per-group budgets."""
    if not content:
        return {}
    local = _local(now_utc, content.get("timezone"))
    wd = local.weekday()                                   # Monday = 0, same order as policy["schedule"]
    quota = content["quota"]["weekend_minutes" if wd >= 5 else "weekday_minutes"]
    row = content["schedule"][wd]
    slot = local.hour * 2 + local.minute // 30
    open_now = row[slot] == "1"
    closed_all_day = "1" not in row
    ranges = [] if closed_all_day else schedule_ranges(row).split(", ")
    if not open_now:
        status = ("Ngoài giờ", "is-closed")
    elif remaining_seconds is not None and remaining_seconds <= LOW_SECONDS:
        status = ("Sắp hết", "is-low")
    else:
        status = ("Đang mở", "is-open")

    idx = rule_group_index(content.get("app_rules"))
    used: dict[str, int] = {}
    for r in roll_today:
        if r["type"] == "app_stop":
            g = group_of(r["subject"], idx)
            if g:
                used[g] = used.get(g, 0) + int(r["seconds"])
    groups = []
    for b in content.get("app_budgets") or ():
        limit = int(b["minutes"]) * 60
        u = used.get(b["group"], 0)
        left = max(0, limit - u)
        if left <= 0:
            st = ("Hết giờ", "is-blocked")
        else:
            st = (f"Còn {fmt_dur(left)}", "is-low" if left <= max(LOW_SECONDS, limit // 4) else "is-open")   # low = last 10 min or last quarter
        tone = group_tone(b["group"])
        groups.append({"name": b["group"], "label": group_label(b["group"]), "tone": tone, "icon": group_icon(tone),
                       "limit_minutes": int(b["minutes"]), "limit_seconds": limit, "used_seconds": u, "left_seconds": left,
                       "status": st[0], "status_class": st[1]})
    return {"quota_today_minutes": int(quota), "weekday": wd, "open_now": open_now, "closed_all_day": closed_all_day,
            "ranges": ranges, "status": status[0], "status_class": status[1], "groups": groups}


def group_share(roll: Iterable[Mapping], index: Mapping[str, str]) -> list[dict]:
    """Share of app time by rule group ('Khác' for apps without a group). Empty when no app has a group."""
    per: dict[str | None, int] = {}
    for r in roll:
        if r["type"] == "app_stop":
            g = group_of(r["subject"], index)
            per[g] = per.get(g, 0) + int(r["seconds"])
    total = sum(per.values())
    if not total or not any(g for g in per):
        return []
    out = [{"name": g, "label": group_label(g), "tone": group_tone(g), "seconds": s, "pct": round(100 * s / total)}
           for g, s in sorted(per.items(), key=lambda kv: (kv[0] is None, -kv[1]))]
    return out
