"""Policies: agent download (ETag/304), child-readable rule changes, parent GET/PUT."""
from __future__ import annotations

import re

from fastapi import APIRouter, Header, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select

from .. import signing
from ..deps import Account, CsrfDep, DbDep, DeviceDep, ParentOnly, SettingsDep, client_ip
from ..errors import not_found
from ..models import Audit
from ..schemas import PolicyPut
from ..services import access
from ..services.children import save_policy_and_notify
from ..services.policy_service import device_policy_key, latest_policy_row, policy_content
from ..timeutil import to_iso

router = APIRouter(tags=["policy"])


def _etag_version(header: str | None) -> int | None:
    m = re.search(r"(\d+)", header or "")
    return int(m.group(1)) if m else None


@router.get("/api/v1/policy", tags=["agent"])
def get_policy(device: DeviceDep, db: DbDep, settings: SettingsDep,
               if_none_match: str | None = Header(default=None)):
    """Signed policy for this device. 304 when the agent already has the latest version."""
    row = latest_policy_row(db, device.child_id)
    if row is None:
        raise not_found("policy")
    headers = {"ETag": f'"{row.version}"'}
    if _etag_version(if_none_match) == row.version:
        return Response(status_code=304, headers=headers)
    signed = signing.sign_policy(policy_content(row), device_policy_key(settings, device))
    return JSONResponse(signed, headers=headers)


@router.get("/api/v1/rule-changes", tags=["agent"])
def rule_changes(device: DeviceDep, db: DbDep, limit: int = 50):
    """The child-readable log of what the parent changed (transparency, NT5)."""
    limit = max(1, min(limit, 200))
    rows = db.scalars(select(Audit).where(Audit.child_id == device.child_id, Audit.visible_to_child.is_(True))
                      .order_by(Audit.ts.desc(), Audit.id.desc()).limit(limit))
    return [{"ts": to_iso(r.ts), "summary": r.summary, "by": r.actor_name} for r in rows]


@router.get("/api/v1/parent/children/{child_id}/policy", tags=["parent: policy"])
def parent_get_policy(child_id: str, account: Account, db: DbDep):
    child = access.get_child_for(db, account, child_id)
    row = latest_policy_row(db, child.id)
    if row is None:
        raise not_found("policy")
    return policy_content(row)


@router.put("/api/v1/parent/children/{child_id}/policy", tags=["parent: policy"], dependencies=[CsrfDep])
def parent_put_policy(child_id: str, body: PolicyPut, request: Request, parent: ParentOnly, db: DbDep,
                      settings: SettingsDep):
    """Creates a NEW version (version+1), audits old/new values, tells the devices to fetch it."""
    child = access.get_child_for(db, parent, child_id, write=True)
    row = save_policy_and_notify(db, settings, request.app.state.hub, request.app.state.session_factory,
                                 parent=parent, child=child, editable=body.model_dump(), ip=client_ip(request, settings))
    return {"version": row.version}
