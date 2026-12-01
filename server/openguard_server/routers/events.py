"""Agent-facing: heartbeat and event batches."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header

from ..deps import DbDep, DeviceDep, SettingsDep
from ..errors import ApiError
from ..schemas_core import EventBatch, HeartbeatRequest
from ..services import commands as cmds
from ..services.devices import record_heartbeat
from ..services.ingest import ingest_batch
from ..services.policy_service import latest_policy_row
from ..timeutil import to_iso, utcnow

router = APIRouter(prefix="/api/v1", tags=["agent"])


@router.post("/heartbeat")
def heartbeat(body: HeartbeatRequest, device: DeviceDep, db: DbDep, settings: SettingsDep):
    """Every 60 s: status in; latest policy version, pending signed commands and notices out."""
    for cid in body.acked_commands:
        cmds.mark_acked(db, device, cid)
    record_heartbeat(db, device, body)
    db.flush()                                    # make the acks visible to the pending query
    now = utcnow()
    wire = []
    for row in cmds.pending_commands(db, device, now):
        if row.sent_at is None:
            row.sent_at = now
        wire.append(cmds.wire_command(settings, device, row))
    notices = [cmds.notice_wire(n) for n in cmds.due_notices(db, device, now)]
    latest = latest_policy_row(db, device.child_id)
    db.commit()
    return {"server_time": to_iso(now), "policy_version": latest.version if latest else 0,
            "commands": wire, "notices": notices}


@router.post("/events")
def post_events(body: EventBatch, device: DeviceDep, db: DbDep,
                idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None):
    """Idempotent batch upload: a batch_id that was already processed is acknowledged but not counted again."""
    if idempotency_key != body.batch_id:
        raise ApiError(400, "invalid_request", "Idempotency-Key header must equal batch_id")
    accepted, duplicate = ingest_batch(db, device, body)
    if not duplicate:
        db.commit()
    return {"accepted": accepted, "duplicate": duplicate}
