"""Jinja filters (framework-free so templates can be render-tested without FastAPI)."""
from __future__ import annotations

from .services.aggregation import format_duration
from .timeutil import to_iso


def fmt_dt(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "-"


def fmt_dur(seconds) -> str:
    return format_duration(seconds or 0)


def install(env) -> None:
    env.filters["dt"] = fmt_dt
    env.filters["duration"] = fmt_dur
    env.filters["iso"] = to_iso
