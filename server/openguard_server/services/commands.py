"""Commands: create, sign, deliver (WebSocket or heartbeat), acknowledge; latency figures."""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import signing
from ..config import Settings
from ..errors import ApiError
from ..models import Command, Device, Notice
from ..schemas_core import COMMANDS
from ..timeutil import to_iso, utcnow
from .policy_service import device_policy_key

COMMAND_TTL = timedelta(minutes=5)
NOTICE_MAX_DELIVERIES = 3
NOTICE_MAX_AGE = timedelta(hours=1)

MINUTES_RANGE = {"add_minutes": (1, 240), "pause": (1, 240)}


def issue_command(db: Session, device: Device, cmd: str, minutes: int | None, created_by: str) -> Command:
    """Create a command row (caller commits). Validates cmd/minutes."""
    if cmd not in COMMANDS:
        raise ApiError(422, "invalid_request", "unknown command")
    lo_hi = MINUTES_RANGE.get(cmd)
    if lo_hi:
        if minutes is None or not lo_hi[0] <= minutes <= lo_hi[1]:
            raise ApiError(422, "invalid_request", f"{cmd} needs minutes between {lo_hi[0]} and {lo_hi[1]}")
    else:
        minutes = None
    now = utcnow()
    row = Command(device_id=device.id, child_id=device.child_id, cmd=cmd, minutes=minutes,
                  issued_at=now, expires_at=now + COMMAND_TTL, created_by=created_by[:80])
    db.add(row)
    return row


def wire_command(settings: Settings, device: Device, row: Command) -> dict:
    """The signed JSON object sent to the agent (exactly the 7 signed fields + sig)."""
    return signing.sign_command({
        "id": row.id, "device_id": row.device_id, "cmd": row.cmd, "minutes": row.minutes, "until": None,
        "issued_at": to_iso(row.issued_at), "expires_at": to_iso(row.expires_at),
    }, device_policy_key(settings, device))


def pending_commands(db: Session, device: Device, now: datetime | None = None) -> list[Command]:
    now = now or utcnow()
    return list(db.scalars(select(Command).where(
        Command.device_id == device.id, Command.acked_at.is_(None), Command.expires_at > now,
    ).order_by(Command.issued_at).limit(50)))


def mark_sent(db: Session, command_id: str, when: datetime | None = None) -> None:
    row = db.get(Command, command_id)
    if row is not None and row.sent_at is None:
        row.sent_at = when or utcnow()


def mark_acked(db: Session, device: Device, command_id: str, applied_at: datetime | None = None) -> bool:
    """Ack only commands that belong to this device. Returns True if a row was updated."""
    row = db.scalars(select(Command).where(Command.id == command_id, Command.device_id == device.id)).first()
    if row is None:
        return False
    if row.acked_at is None:
        row.acked_at = utcnow()
    if applied_at is not None and row.applied_at_agent is None:
        row.applied_at_agent = applied_at
    return True


def latency_rows(rows: list[Command]) -> list[dict]:
    """Server-clock latencies (seconds) for the dashboard latency table.
    applied_at_agent is on the agent's clock, so it is shown raw (see protocol §7)."""
    out = []
    for r in rows:
        def delta(a, b):
            return None if a is None or b is None else int((a - b).total_seconds())
        out.append({"id": r.id, "cmd": r.cmd, "minutes": r.minutes, "issued_at": r.issued_at,
                    "sent_after": delta(r.sent_at, r.issued_at), "acked_after": delta(r.acked_at, r.issued_at),
                    "applied_at_agent": r.applied_at_agent, "by": r.created_by or ""})
    return out


# ------------------------------------------------------------------- notices --
def add_notice(db: Session, device: Device, text: str) -> Notice:
    n = Notice(device_id=device.id, child_id=device.child_id, created_at=utcnow(), text=text[:300])
    db.add(n)
    return n


def due_notices(db: Session, device: Device, now: datetime | None = None) -> list[Notice]:
    """Recent notices, redelivered a few times (heartbeat responses can be lost). The agent
    de-duplicates by id."""
    now = now or utcnow()
    rows = list(db.scalars(select(Notice).where(
        Notice.device_id == device.id, Notice.created_at >= now - NOTICE_MAX_AGE,
        Notice.deliveries < NOTICE_MAX_DELIVERIES).order_by(Notice.created_at).limit(20)))
    for n in rows:
        n.deliveries += 1
    return rows


def notice_wire(n: Notice) -> dict:
    return {"id": n.id, "ts": to_iso(n.created_at), "text": n.text}
