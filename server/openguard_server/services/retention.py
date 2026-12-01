"""90-day retention job and the 'delete all data of my child' flow."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import (Audit, Child, Command, DailyRollup, Device, EnrollmentCode, Event, EventBatch, Notice,
                      Parent, Request, UsageDay, WebSession)
from ..timeutil import retention_cutoff, retention_cutoff_day, utcnow
from .audit import write_audit
from .commands import issue_command


def purge_old_data(db: Session, *, now: datetime | None = None, days: int = 90, audit_days: int = 365) -> dict:
    """Delete child activity data older than `days`. Commits. Returns counts per table."""
    now = now or utcnow()
    cut = retention_cutoff(now, days)
    cut_day = retention_cutoff_day(now, days)
    counts = {
        "event": db.execute(delete(Event).where(Event.ts < cut)).rowcount,
        "daily_rollup": db.execute(delete(DailyRollup).where(DailyRollup.day < cut_day)).rowcount,
        "usage_day": db.execute(delete(UsageDay).where(UsageDay.day < cut_day)).rowcount,
        "event_batch": db.execute(delete(EventBatch).where(EventBatch.received_at < cut)).rowcount,
        "request": db.execute(delete(Request).where(Request.created_at < cut)).rowcount,
        "command": db.execute(delete(Command).where(Command.issued_at < cut)).rowcount,
        "notice": db.execute(delete(Notice).where(Notice.created_at < cut)).rowcount,
        "audit": db.execute(delete(Audit).where(Audit.ts < retention_cutoff(now, audit_days))).rowcount,
        "web_session": db.execute(delete(WebSession).where(WebSession.expires_at < now)).rowcount,
        "enrollment_code": db.execute(delete(EnrollmentCode).where(EnrollmentCode.expires_at < cut)).rowcount,
    }
    db.commit()
    return counts


def delete_all_child_data(db: Session, child: Child, *, actor: Parent, ip: str) -> dict:
    """Erase everything recorded about the child (events, rollups, usage, requests, notices,
    command history, idempotency ledger) and queue a `wipe_cache` command for each active
    device so the agent cache is wiped too. Policies/rules and the audit trail are kept
    (the audit row for this deletion is added). Caller commits; returns the new commands."""
    cid = child.id
    counts = {
        "event": db.execute(delete(Event).where(Event.child_id == cid)).rowcount,
        "daily_rollup": db.execute(delete(DailyRollup).where(DailyRollup.child_id == cid)).rowcount,
        "usage_day": db.execute(delete(UsageDay).where(UsageDay.child_id == cid)).rowcount,
        "request": db.execute(delete(Request).where(Request.child_id == cid)).rowcount,
        "notice": db.execute(delete(Notice).where(Notice.child_id == cid)).rowcount,
        "command": db.execute(delete(Command).where(Command.child_id == cid)).rowcount,
    }
    device_ids = [d for d in db.scalars(select(Device.id).where(Device.child_id == cid))]
    if device_ids:
        counts["event_batch"] = db.execute(delete(EventBatch).where(EventBatch.device_id.in_(device_ids))).rowcount
    queued = []
    for dev in db.scalars(select(Device).where(Device.child_id == cid, Device.revoked_at.is_(None))):
        queued.append((dev, issue_command(db, dev, "wipe_cache", None, actor.display_name)))
    write_audit(db, actor=actor, ip=ip, action="child.data_delete", child_id=cid, target_type="child",
                target_id=cid, new=counts, summary="All recorded data about this child was deleted",
                visible_to_child=True)
    return {"counts": counts, "commands": queued}
