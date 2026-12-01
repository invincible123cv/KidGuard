"""Event ingestion: idempotent batches, daily rollups, child requests."""
from __future__ import annotations

import json
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import DailyRollup, Device, Event, EventBatch, Request
from ..schemas_core import EventBatch as EventBatchIn
from ..timeutil import local_day, parse_iso, utcnow
from .policy_service import latest_policy_row

MAX_PAST = timedelta(days=100)
MAX_FUTURE = timedelta(days=1)
REQUEST_DEDUPE = timedelta(minutes=10)


def _child_timezone(db: Session, child_id: str) -> str | None:
    row = latest_policy_row(db, child_id)
    return json.loads(row.content_json).get("timezone") if row else None


def ingest_batch(db: Session, device: Device, batch: EventBatchIn) -> tuple[int, bool]:
    """Store a batch. Returns (accepted, duplicate). Caller commits on success.

    Timestamps outside [now-100d, now+1d] are clamped instead of rejected: an agent whose clock
    is wrong must not get its outbox stuck behind a permanently failing batch.
    """
    for e in batch.events:
        if e.device_id != device.id or e.child_id != device.child_id:
            raise ApiError(422, "identity_mismatch", "event ids do not match the authenticated device")

    already = db.scalar(select(EventBatch.id).where(EventBatch.device_id == device.id,
                                                    EventBatch.batch_id == batch.batch_id))
    if already is not None:
        return 0, True

    now = utcnow()
    tz = _child_timezone(db, device.child_id)
    rollups: dict[tuple[str, str, str], list[int]] = {}
    requests_to_add: list[tuple[str, str, int]] = []

    db.add(EventBatch(device_id=device.id, batch_id=batch.batch_id, received_at=now, event_count=len(batch.events)))
    for e in batch.events:
        ts = min(max(parse_iso(e.ts), now - MAX_PAST), now + MAX_FUTURE)
        subject = e.subject.lower() if e.type in ("domain_query", "blocked_domain") else e.subject
        db.add(Event(ts=ts, device_id=device.id, child_id=device.child_id, type=e.type, subject=subject,
                     duration_sec=e.duration_sec, policy_id=e.policy_id))
        key = (local_day(ts, tz), e.type, subject)
        acc = rollups.setdefault(key, [0, 0])
        acc[0] += 1
        acc[1] += e.duration_sec
        if e.type == "unlock_request":
            kind, _, dom = subject.partition(":")
            requests_to_add.append(("more_time" if kind == "more_time" else "domain",
                                    "" if kind == "more_time" else dom.lower(), e.duration_sec))

    for (day, typ, subject), (count, seconds) in rollups.items():
        row = db.get(DailyRollup, (device.child_id, day, typ, subject))
        if row is None:
            db.add(DailyRollup(child_id=device.child_id, day=day, type=typ, subject=subject,
                               count=count, seconds=seconds))
        else:
            row.count += count
            row.seconds += seconds

    for kind, subject, seconds in requests_to_add:
        dup = db.scalar(select(Request.id).where(
            Request.child_id == device.child_id, Request.kind == kind, Request.subject == subject,
            Request.status == "pending", Request.created_at >= now - REQUEST_DEDUPE))
        if dup is None:
            db.add(Request(child_id=device.child_id, device_id=device.id, kind=kind, subject=subject,
                           requested_seconds=seconds, status="pending", created_at=now))
    try:
        db.flush()
    except IntegrityError:           # a concurrent retry of the same batch won the race
        db.rollback()
        return 0, True
    return len(batch.events), False
