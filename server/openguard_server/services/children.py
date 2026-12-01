"""Child lifecycle, child-view logins, command dispatch, request decisions.
Shared by the JSON API and the HTML dashboard so both behave identically."""
from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .. import security
from ..config import Settings
from ..errors import ApiError
from ..models import Child, Command, Device, Parent, Request
from ..timeutil import utcnow
from . import commands as cmds
from .access import devices_for_child
from .audit import write_audit
from .devices import revoke_device
from .hub import Hub
from .policy_service import create_policy_version, latest_policy_row, load_default_profile, policy_content, editable_part

COMMAND_SUMMARY = {
    "lock": "Parent locked the computer",
    "unlock": "Parent unlocked the computer",
    "add_minutes": "Parent added {m} more minutes",
    "pause": "Parent paused the rules for {m} minutes",
    "resume": "Parent turned the rules back on",
    "policy_changed": "Rules updated",
    "wipe_cache": "Data on this computer was deleted",
    "revoke": "This computer was removed",
}


# ------------------------------------------------------------------ children --
def create_child(db: Session, settings: Settings, parent: Parent, name: str, age: int | None, ip: str) -> Child:
    child = Child(parent_id=parent.id, name=name.strip(), age=age, created_at=utcnow())
    db.add(child)
    db.flush()
    write_audit(db, actor=parent, ip=ip, action="child.create", child_id=child.id, target_type="child",
                target_id=child.id, new={"name": child.name, "age": age}, summary=f"Profile created for {child.name}",
                visible_to_child=False)
    create_policy_version(db, child=child, editable=load_default_profile(settings), by_name=parent.display_name,
                          actor=parent, ip=ip, action="policy.create", visible_to_child=True)
    return child


def create_child_login(db: Session, parent: Parent, child: Child, login: str, password: str,
                       display_name: str | None, ip: str) -> Parent:
    login_norm = login.strip().lower()
    err = security.validate_password(password, login_norm)
    if err:
        raise ApiError(422, "invalid_request", err)
    if db.scalars(select(Parent).where(Parent.login == login_norm)).first():
        raise ApiError(409, "conflict", "that login name is already taken")
    acct = Parent(login=login_norm, display_name=(display_name or child.name)[:80],
                  password_hash=security.hash_password(password), role="child_view",
                  owner_id=parent.id, child_id=child.id, created_at=utcnow())
    db.add(acct)
    write_audit(db, actor=parent, ip=ip, action="child.login_create", child_id=child.id, target_type="child",
                target_id=child.id, summary=f"Read-only login '{login_norm}' created for {child.name}")
    return acct


# ------------------------------------------------------------------- devices --
def revoke_device_and_notify(db: Session, settings: Settings, hub: Hub, parent: Parent, device: Device, ip: str) -> None:
    """Send a signed `revoke` command (pushed immediately if online) and then revoke tokens."""
    row = cmds.issue_command(db, device, "revoke", None, parent.display_name)
    wire = cmds.wire_command(settings, device, row)
    revoke_device(db, device, "parent_removed")
    write_audit(db, actor=parent, ip=ip, action="device.revoke", child_id=device.child_id, target_type="device",
                target_id=device.id, summary=f"Computer '{device.hostname}' was removed", visible_to_child=True)
    db.commit()
    hub.push(device.id, {"type": "command", **wire})


# ------------------------------------------------------------------ commands --
def dispatch_commands(db: Session, settings: Settings, hub: Hub, session_factory, *, parent: Parent, child: Child,
                      cmd: str, minutes: int | None, device_id: str | None, ip: str) -> list[Command]:
    """Create one signed command per active device of the child, audit it (visible to the child),
    commit, then push over WebSocket for the < 5 s path. Offline devices get it on the next heartbeat."""
    devices = devices_for_child(db, child)
    if device_id is not None:
        devices = [d for d in devices if d.id == device_id]
    if not devices:
        raise ApiError(404, "not_found", "no active computer to send this to")
    created: list[tuple[Device, Command]] = []
    for dev in devices:
        created.append((dev, cmds.issue_command(db, dev, cmd, minutes, parent.display_name)))
    write_audit(db, actor=parent, ip=ip, action=f"command.{cmd}", child_id=child.id, target_type="command",
                target_id=created[0][1].id, new={"cmd": cmd, "minutes": minutes, "devices": len(created)},
                summary=COMMAND_SUMMARY[cmd].format(m=minutes), visible_to_child=True)
    db.commit()
    push_commands(settings, hub, session_factory, created)
    return [c for _, c in created]


def push_commands(settings: Settings, hub: Hub, session_factory, pairs: list[tuple[Device, Command]]) -> None:
    def on_sent(command_id: str, when) -> None:
        with session_factory() as s:
            cmds.mark_sent(s, command_id, when)
            s.commit()

    for dev, row in pairs:
        hub.push(dev.id, {"type": "command", **cmds.wire_command(settings, dev, row)}, on_sent)


# ------------------------------------------------------------------ requests --
def decide_request(db: Session, settings: Settings, hub: Hub, session_factory, *, parent: Parent, child: Child,
                   req: Request, approve: bool, reply: str, minutes: int | None, ip: str) -> Request:
    if req.status != "pending":
        raise ApiError(409, "conflict", "this request was already answered")
    now = utcnow()
    req.status = "approved" if approve else "denied"
    req.decided_at, req.decided_by, req.reply = now, parent.display_name, reply.strip()[:200]
    devices = devices_for_child(db, child)
    pairs: list[tuple[Device, Command]] = []
    if approve and req.kind == "more_time":
        mins = minutes or max(1, min(240, (req.requested_seconds or 900) // 60))
        for dev in devices:
            pairs.append((dev, cmds.issue_command(db, dev, "add_minutes", mins, parent.display_name)))
        text = f"Your parent said yes: {mins} more minutes."
    elif approve and req.kind == "domain":
        row = latest_policy_row(db, child.id)
        editable = editable_part(policy_content(row)) if row else load_default_profile(settings)
        rules = [r for r in editable["domain_rules"] if r["domain"] != req.subject]
        rules.append({"domain": req.subject, "action": "allow", "reason": "Approved after a request"})
        editable = dict(editable, domain_rules=rules)
        create_policy_version(db, child=child, editable=editable, by_name=parent.display_name, actor=parent, ip=ip,
                              action="policy.update", visible_to_child=True)
        for dev in devices:
            pairs.append((dev, cmds.issue_command(db, dev, "policy_changed", None, parent.display_name)))
        text = f"Your parent said yes: {req.subject} is allowed now."
    else:
        text = "Your parent said no."
    if req.reply:
        text += f" \"{req.reply}\""
    for dev in devices:
        cmds.add_notice(db, dev, text)
    write_audit(db, actor=parent, ip=ip, action="request.decide", child_id=child.id, target_type="request",
                target_id=req.id, old={"status": "pending"}, new={"status": req.status, "reply": req.reply},
                summary=f"Request ({req.kind}{' ' + req.subject if req.subject else ''}) {req.status}",
                visible_to_child=True)
    db.commit()
    push_commands(settings, hub, session_factory, pairs)
    return req


def wipe_children_accounts(db: Session, child: Child) -> None:
    """Remove child_view logins of a deleted child (no FK, so done explicitly)."""
    db.execute(delete(Parent).where(Parent.role == "child_view", Parent.child_id == child.id))


def save_policy_and_notify(db: Session, settings: Settings, hub: Hub, session_factory, *, parent: Parent, child: Child,
                           editable: dict[str, Any], ip: str, action: str = "policy.update"):
    """New policy version (+audit with old/new) and a signed `policy_changed` command per device
    so the change reaches the PC within seconds (WebSocket) or one heartbeat (<= 60 s)."""
    row = create_policy_version(db, child=child, editable=editable, by_name=parent.display_name, actor=parent,
                                ip=ip, action=action, visible_to_child=True)
    pairs = [(d, cmds.issue_command(db, d, "policy_changed", None, parent.display_name))
             for d in devices_for_child(db, child)]
    db.commit()
    push_commands(settings, hub, session_factory, pairs)
    return row
