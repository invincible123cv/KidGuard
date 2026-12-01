"""Quick actions: lock / unlock / add minutes / pause (2 h) / resume, plus the latency log."""
from __future__ import annotations

from fastapi import APIRouter, Request
from sqlalchemy import select

from ..deps import Account, CsrfDep, DbDep, ParentOnly, SettingsDep, client_ip
from ..models import Command
from ..schemas import CommandIn
from ..services import access
from ..services.children import dispatch_commands
from ..services.commands import latency_rows
from ..timeutil import to_iso

router = APIRouter(prefix="/api/v1/parent", tags=["parent: commands"])


@router.post("/children/{child_id}/commands", status_code=201, dependencies=[CsrfDep])
def send_command(child_id: str, body: CommandIn, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    rows = dispatch_commands(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent,
                             child=child, cmd=body.cmd, minutes=body.minutes, device_id=body.device_id,
                             ip=client_ip(request, settings))
    return [{"id": r.id, "device_id": r.device_id, "cmd": r.cmd, "minutes": r.minutes,
             "issued_at": to_iso(r.issued_at)} for r in rows]


@router.get("/children/{child_id}/commands")
def command_log(child_id: str, account: Account, db: DbDep, limit: int = 30):
    """Latency log: issued_at (dashboard click) -> sent -> acked, in seconds (server clock)."""
    child = access.get_child_for(db, account, child_id)
    rows = db.scalars(select(Command).where(Command.child_id == child.id)
                      .order_by(Command.issued_at.desc()).limit(max(1, min(limit, 200)))).all()
    out = []
    for item in latency_rows(list(rows)):
        item["issued_at"] = to_iso(item["issued_at"])
        item["applied_at_agent"] = to_iso(item["applied_at_agent"])
        out.append(item)
    return out
