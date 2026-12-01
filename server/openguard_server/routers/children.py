"""Children, devices, pairing codes, child-view logins, delete-all-data (parent REST API)."""
from __future__ import annotations

from fastapi import APIRouter, Request
from sqlalchemy import delete, func, select

from ..deps import Account, CsrfDep, DbDep, ParentOnly, SettingsDep, client_ip
from ..errors import ApiError
from ..models import Audit, Child, Device, Request as ChildRequest
from ..schemas import (ChildIn, ChildLoginIn, ChildOut, ChildPatch, DeleteDataIn, DeviceOut, PairingOut)
from ..services import access
from ..services.audit import write_audit
from ..services.children import (create_child, create_child_login, push_commands, revoke_device_and_notify,
                                 wipe_children_accounts)
from ..services.devices import create_pairing_code
from ..services.pin import cert_fingerprint
from ..services.retention import delete_all_child_data
from ..timeutil import to_iso

router = APIRouter(prefix="/api/v1/parent", tags=["parent: children & devices"])


def device_out(d: Device) -> DeviceOut:
    return DeviceOut(id=d.id, hostname=d.hostname, os=d.os, agent_version=d.agent_version,
                     enrolled_at=to_iso(d.enrolled_at), last_seen_at=to_iso(d.last_seen_at), last_state=d.last_state,
                     last_used_seconds=d.last_used_seconds, last_remaining_seconds=d.last_remaining_seconds,
                     last_policy_version=d.last_policy_version, clock_suspect=d.clock_suspect,
                     revoked=d.revoked_at is not None)


def child_out(db, child: Child) -> ChildOut:
    devs = db.scalar(select(func.count()).select_from(Device).where(Device.child_id == child.id, Device.revoked_at.is_(None)))
    pend = db.scalar(select(func.count()).select_from(ChildRequest).where(ChildRequest.child_id == child.id,
                                                                          ChildRequest.status == "pending"))
    return ChildOut(id=child.id, name=child.name, age=child.age, device_count=devs or 0, pending_requests=pend or 0)


@router.get("/children", response_model=list[ChildOut])
def list_children(account: Account, db: DbDep):
    return [child_out(db, c) for c in access.children_for(db, account)]


@router.post("/children", response_model=ChildOut, status_code=201, dependencies=[CsrfDep])
def add_child(body: ChildIn, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = create_child(db, settings, parent, body.name, body.age, client_ip(request, settings))
    db.commit()
    return child_out(db, child)


@router.get("/children/{child_id}", response_model=ChildOut)
def get_child(child_id: str, account: Account, db: DbDep):
    return child_out(db, access.get_child_for(db, account, child_id))


@router.patch("/children/{child_id}", response_model=ChildOut, dependencies=[CsrfDep])
def patch_child(child_id: str, body: ChildPatch, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    old = {"name": child.name, "age": child.age}
    if body.name is not None:
        child.name = body.name.strip()
    if body.age is not None:
        child.age = body.age
    write_audit(db, actor=parent, ip=client_ip(request, settings), action="child.update", child_id=child.id,
                target_type="child", target_id=child.id, old=old, new={"name": child.name, "age": child.age},
                summary="Profile edited")
    db.commit()
    return child_out(db, child)


@router.delete("/children/{child_id}", status_code=204, dependencies=[CsrfDep])
def remove_child(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    """Removes the child, all their data and devices (agents are told to revoke)."""
    child = access.get_child_for(db, parent, child_id, write=True)
    hub = request.app.state.hub
    for dev in access.devices_for_child(db, child):
        revoke_device_and_notify(db, settings, hub, parent, dev, client_ip(request, settings))
    ip = client_ip(request, settings)
    name, cid = child.name, child.id
    wipe_children_accounts(db, child)
    db.execute(delete(Audit).where(Audit.child_id == cid))
    db.delete(child)                                   # FK ON DELETE CASCADE removes the rest
    write_audit(db, actor=parent, ip=ip, action="child.delete", summary=f"Profile '{name}' and all its data deleted")
    db.commit()


@router.get("/children/{child_id}/devices", response_model=list[DeviceOut])
def list_devices(child_id: str, account: Account, db: DbDep):
    child = access.get_child_for(db, account, child_id)
    return [device_out(d) for d in access.devices_for_child(db, child, include_revoked=True)]


@router.delete("/devices/{device_id}", status_code=204, dependencies=[CsrfDep])
def revoke(device_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    device = access.get_device_for(db, parent, device_id, write=True)
    if device.revoked_at is not None:
        return
    revoke_device_and_notify(db, settings, request.app.state.hub, parent, device, client_ip(request, settings))


@router.post("/children/{child_id}/pairing-code", response_model=PairingOut, status_code=201, dependencies=[CsrfDep])
def pairing_code(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    code, row = create_pairing_code(db, settings, parent=parent, child=child, ip=client_ip(request, settings))
    db.commit()
    return PairingOut(code=code, expires_at=to_iso(row.expires_at), server_pin=cert_fingerprint(settings.cert_file))


@router.post("/children/{child_id}/child-login", status_code=201, dependencies=[CsrfDep])
def child_login(child_id: str, body: ChildLoginIn, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    acct = create_child_login(db, parent, child, body.login, body.password, body.display_name, client_ip(request, settings))
    db.commit()
    return {"id": acct.id, "login": acct.login, "role": acct.role}


@router.delete("/children/{child_id}/data", dependencies=[CsrfDep])
def delete_data(child_id: str, body: DeleteDataIn, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    """'Delete all my child's data': the body must repeat the child's name (typed confirmation)."""
    child = access.get_child_for(db, parent, child_id, write=True)
    if body.confirm.strip() != child.name:
        raise ApiError(422, "invalid_request", "confirmation does not match the child's name")
    result = delete_all_child_data(db, child, actor=parent, ip=client_ip(request, settings))
    db.commit()
    push_commands(settings, request.app.state.hub, request.app.state.session_factory, result["commands"])
    return {"deleted": result["counts"], "wipe_commands_queued": len(result["commands"])}
