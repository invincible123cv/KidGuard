"""Agent-facing: enrollment, token refresh, uninstall authorisation."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..deps import DbDep, DeviceDep, SettingsDep, client_ip, rate_limit
from ..errors import ApiError
from ..models import Parent
from ..schemas_core import EnrollRequest, RefreshRequest, UninstallAuthorize
from ..services.access import get_device_owned_by
from ..services.audit import write_audit
from ..services.devices import enroll_device, refresh_tokens, revoke_device
from .auth import authenticate

router = APIRouter(prefix="/api/v1", tags=["agent"])


@router.post("/enroll", dependencies=[Depends(rate_limit("enroll"))])
def enroll(body: EnrollRequest, request: Request, db: DbDep, settings: SettingsDep):
    """Exchange a one-time pairing code for device credentials. This is the recorded consent point."""
    result = enroll_device(db, settings, body, client_ip(request, settings))
    db.commit()
    return result


@router.post("/token/refresh", dependencies=[Depends(rate_limit("refresh"))])
def refresh(body: RefreshRequest, db: DbDep, settings: SettingsDep):
    result = refresh_tokens(db, settings, body.device_id, body.refresh_token)
    db.commit()
    return result


@router.post("/agent/uninstall-authorize", dependencies=[Depends(rate_limit("uninstall"))])
def uninstall_authorize(body: UninstallAuthorize, request: Request, device: DeviceDep, db: DbDep, settings: SettingsDep):
    """Legal uninstall: the owning parent proves who they are on the child's PC; the device is revoked
    and the action is audited (visible to the child)."""
    ip = client_ip(request, settings)
    acct: Parent = authenticate(db, settings, body.email, body.password, body.totp, ip)
    if acct.role != "parent" or get_device_owned_by(db, acct.id, device.id) is None:
        raise ApiError(403, "not_owner", "only the parent who owns this device can uninstall it")
    write_audit(db, actor=acct, ip=ip, action="device.uninstall", child_id=device.child_id, target_type="device",
                target_id=device.id, summary=f"Computer '{device.hostname}' was uninstalled by the parent",
                visible_to_child=True)
    revoke_device(db, device, "uninstalled")
    db.commit()
    return {"ok": True}
