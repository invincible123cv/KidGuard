"""Thin DB readers feeding the pure aggregation functions (always via pre-aggregated tables)."""
from __future__ import annotations

from datetime import date, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Child, DailyRollup, Device, Request, UsageDay
from . import aggregation as ag


def rollup_rows(db: Session, child: Child, days: int, today: date) -> list[dict]:
    since = (today - timedelta(days=days - 1)).isoformat()
    rows = db.execute(select(DailyRollup.day, DailyRollup.type, DailyRollup.subject, DailyRollup.count,
                             DailyRollup.seconds).where(DailyRollup.child_id == child.id, DailyRollup.day >= since))
    return [dict(day=r.day, type=r.type, subject=r.subject, count=r.count, seconds=r.seconds) for r in rows]


def usage_rows(db: Session, child: Child, days: int, today: date) -> list[dict]:
    since = (today - timedelta(days=days - 1)).isoformat()
    rows = db.execute(select(UsageDay.day, func.sum(UsageDay.used_seconds).label("s"))
                      .where(UsageDay.child_id == child.id, UsageDay.day >= since).group_by(UsageDay.day))
    return [{"day": r.day, "seconds": int(r.s or 0)} for r in rows]


def build_report(db: Session, child: Child, today: date, days: int = 14) -> dict:
    roll = rollup_rows(db, child, days, today)
    per_day = ag.usage_per_day(usage_rows(db, child, days, today), today, days)
    return {
        "days": days, "per_day": per_day, "weeks": ag.week_totals(per_day),
        "top_apps": ag.top_apps(roll), "top_domains": ag.top_domains(roll), "blocks": ag.block_summary(roll),
        "today_seconds": per_day[-1]["seconds"] if per_day else 0,
        "total_seconds": sum(d["seconds"] for d in per_day),
    }


def request_list(db: Session, child: Child, status: str | None = None, limit: int = 100) -> list[Request]:
    stmt = select(Request).where(Request.child_id == child.id)
    if status:
        stmt = stmt.where(Request.status == status)
    return list(db.scalars(stmt.order_by(Request.created_at.desc()).limit(limit)))


def first_device_state(db: Session, child: Child) -> Device | None:
    return db.scalars(select(Device).where(Device.child_id == child.id, Device.revoked_at.is_(None))
                      .order_by(Device.last_seen_at.desc())).first()
