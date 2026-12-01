"""Pure report aggregation over pre-aggregated daily rollup rows (framework-free).

A rollup row is a mapping: {"day": "YYYY-MM-DD", "type": str, "subject": str,
"count": int, "seconds": int}. Usage rows: {"day": ..., "seconds": int} (already
summed over devices).
"""
from __future__ import annotations

import csv
import io
from datetime import date, timedelta
from typing import Iterable, Mapping

BLOCK_TYPES = ("blocked_app", "blocked_domain")


def date_range(today: date, days: int) -> list[str]:
    return [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]


def usage_per_day(usage_rows: Iterable[Mapping], today: date, days: int = 14) -> list[dict]:
    totals: dict[str, int] = {}
    for r in usage_rows:
        totals[r["day"]] = totals.get(r["day"], 0) + int(r["seconds"])
    return [{"day": d, "seconds": totals.get(d, 0)} for d in date_range(today, days)]


def week_totals(per_day: list[dict]) -> list[dict]:
    weeks: dict[str, dict] = {}
    for item in per_day:
        y, w, _ = date.fromisoformat(item["day"]).isocalendar()
        key = f"{y}-W{w:02d}"
        entry = weeks.setdefault(key, {"week": key, "seconds": 0, "days": 0})
        entry["seconds"] += item["seconds"]
        entry["days"] += 1
    for e in weeks.values():
        e["avg_seconds"] = e["seconds"] // e["days"] if e["days"] else 0
    return [weeks[k] for k in sorted(weeks)]


def top_apps(rows: Iterable[Mapping], n: int = 10) -> list[dict]:
    acc: dict[str, dict] = {}
    for r in rows:
        if r["type"] != "app_stop":
            continue
        e = acc.setdefault(r["subject"], {"name": r["subject"], "seconds": 0, "sessions": 0})
        e["seconds"] += int(r["seconds"])
        e["sessions"] += int(r["count"])
    return sorted(acc.values(), key=lambda e: (-e["seconds"], e["name"]))[:n]


def top_domains(rows: Iterable[Mapping], n: int = 10) -> list[dict]:
    acc: dict[str, int] = {}
    for r in rows:
        if r["type"] == "domain_query":
            acc[r["subject"]] = acc.get(r["subject"], 0) + int(r["count"])
    return [{"name": k, "count": v} for k, v in sorted(acc.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def block_summary(rows: Iterable[Mapping], n: int = 10) -> dict:
    per_day: dict[str, int] = {}
    top: dict[str, dict] = {}
    total_apps = total_domains = 0
    for r in rows:
        if r["type"] not in BLOCK_TYPES:
            continue
        c = int(r["count"])
        per_day[r["day"]] = per_day.get(r["day"], 0) + c
        if r["type"] == "blocked_app":
            total_apps += c
        else:
            total_domains += c
        e = top.setdefault(r["subject"], {"name": r["subject"], "kind": r["type"], "count": 0})
        e["count"] += c
    ordered = sorted(top.values(), key=lambda e: (-e["count"], e["name"]))[:n]
    return {"total": total_apps + total_domains, "apps": total_apps, "domains": total_domains,
            "per_day": per_day, "top": ordered}


def format_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m = rem // 60
    if h and m:
        return f"{h} h {m} min"
    if h:
        return f"{h} h"
    return f"{m} min"


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def rollups_to_csv(rows: Iterable[Mapping]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["day", "type", "subject", "count", "seconds"])
    for r in sorted(rows, key=lambda r: (r["day"], r["type"], r["subject"])):
        w.writerow([r["day"], r["type"], _csv_safe(str(r["subject"])), r["count"], r["seconds"]])
    return buf.getvalue()
