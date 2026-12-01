"""Child requests (more time / 'blocked by mistake') and the parent's decision."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Request

from ..deps import Account, CsrfDep, DbDep, ParentOnly, SettingsDep, client_ip
from ..schemas import DecisionIn
from ..services import access
from ..services.children import decide_request
from ..services.report_data import request_list
from ..timeutil import to_iso

router = APIRouter(prefix="/api/v1/parent", tags=["parent: requests"])


def request_dict(r) -> dict:
    return {"id": r.id, "kind": r.kind, "subject": r.subject, "requested_minutes": r.requested_seconds // 60,
            "status": r.status, "created_at": to_iso(r.created_at), "decided_at": to_iso(r.decided_at),
            "decided_by": r.decided_by, "reply": r.reply}


@router.get("/children/{child_id}/requests")
def list_requests(child_id: str, account: Account, db: DbDep, status: Optional[str] = None):
    child = access.get_child_for(db, account, child_id)
    return [request_dict(r) for r in request_list(db, child, status)]


@router.post("/requests/{request_id}/decision", dependencies=[CsrfDep])
def decide(request_id: str, body: DecisionIn, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    req = access.get_request_for(db, parent, request_id, write=True)
    child = access.get_child_for(db, parent, req.child_id, write=True)
    row = decide_request(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent,
                         child=child, req=req, approve=body.approve, reply=body.reply, minutes=body.minutes,
                         ip=client_ip(request, settings))
    return request_dict(row)
