"""THE ownership filter. Every query that reaches a child, device, request, command or
policy goes through these helpers, which put the owner in the WHERE clause itself.
No endpoint may load such a row by id alone. Foreign rows -> 404 (existence not leaked).
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import forbidden, not_found
from ..models import Audit, Child, Command, Device, Parent, Request


def owner_id_of(account: Parent) -> str:
    """The parent id that owns the data this account may see."""
    if account.role == "parent":
        return account.id
    if account.role == "child_view" and account.owner_id:
        return account.owner_id
    raise not_found("child")        # admins (and malformed accounts) own no children


def _require_write(account: Parent) -> None:
    if account.role != "parent":
        raise forbidden("read-only account")


def children_for(db: Session, account: Parent) -> list[Child]:
    owner = owner_id_of(account)
    stmt = select(Child).where(Child.parent_id == owner)
    if account.role == "child_view":
        stmt = stmt.where(Child.id == account.child_id)
    return list(db.scalars(stmt.order_by(Child.created_at, Child.name)))


def get_child_for(db: Session, account: Parent, child_id: str, *, write: bool = False) -> Child:
    if write:
        _require_write(account)
    owner = owner_id_of(account)
    stmt = select(Child).where(Child.id == child_id, Child.parent_id == owner)
    if account.role == "child_view":
        stmt = stmt.where(Child.id == account.child_id)
    child = db.scalars(stmt).first()
    if child is None:
        raise not_found("child")
    return child


def devices_for_child(db: Session, child: Child, *, include_revoked: bool = False) -> list[Device]:
    """`child` must already have been obtained through get_child_for()."""
    stmt = select(Device).where(Device.child_id == child.id)
    if not include_revoked:
        stmt = stmt.where(Device.revoked_at.is_(None))
    return list(db.scalars(stmt.order_by(Device.enrolled_at)))


def get_device_for(db: Session, account: Parent, device_id: str, *, write: bool = False) -> Device:
    if write:
        _require_write(account)
    owner = owner_id_of(account)
    stmt = (select(Device).join(Child, Child.id == Device.child_id)
            .where(Device.id == device_id, Child.parent_id == owner))
    if account.role == "child_view":
        stmt = stmt.where(Child.id == account.child_id)
    dev = db.scalars(stmt).first()
    if dev is None:
        raise not_found("device")
    return dev


def get_request_for(db: Session, account: Parent, request_id: str, *, write: bool = False) -> Request:
    if write:
        _require_write(account)
    owner = owner_id_of(account)
    stmt = (select(Request).join(Child, Child.id == Request.child_id)
            .where(Request.id == request_id, Child.parent_id == owner))
    if account.role == "child_view":
        stmt = stmt.where(Child.id == account.child_id)
    row = db.scalars(stmt).first()
    if row is None:
        raise not_found("request")
    return row


def get_command_for(db: Session, account: Parent, command_id: str) -> Command:
    owner = owner_id_of(account)
    stmt = (select(Command).join(Child, Child.id == Command.child_id)
            .where(Command.id == command_id, Child.parent_id == owner))
    if account.role == "child_view":
        stmt = stmt.where(Child.id == account.child_id)
    row = db.scalars(stmt).first()
    if row is None:
        raise not_found("command")
    return row


def audit_visible_stmt(account: Parent, child: Child):
    """Audit rows of a child that this account may read.
    child_view accounts see only the rows flagged visible_to_child (the rule-change log)."""
    stmt = select(Audit).where(Audit.child_id == child.id)
    if account.role == "child_view":
        stmt = stmt.where(Audit.visible_to_child.is_(True))
    return stmt


def get_device_owned_by(db: Session, parent_id: str, device_id: str) -> Device | None:
    """Used by the agent uninstall flow: device that belongs to this parent, or None."""
    stmt = (select(Device).join(Child, Child.id == Device.child_id)
            .where(Device.id == device_id, Child.parent_id == parent_id))
    return db.scalars(stmt).first()

