"""Audit trail: who, when, from which IP, what, old value, new value."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from ..models import Audit, Parent
from ..timeutil import utcnow


def write_audit(db: Session, *, actor: Parent | None, ip: str, action: str, child_id: str | None = None,
                target_type: str = "", target_id: str = "", old: Any = None, new: Any = None,
                summary: str = "", visible_to_child: bool = False, actor_name: str | None = None) -> Audit:
    """Adds the row to the session (caller commits, so audit and change are atomic)."""
    row = Audit(
        ts=utcnow(),
        actor_id=actor.id if actor else None,
        actor_name=(actor_name if actor_name is not None else (actor.display_name if actor else "system"))[:80],
        ip=(ip or "")[:45],
        action=action[:40],
        child_id=child_id,
        target_type=target_type[:24],
        target_id=(target_id or "")[:36],
        old_value=None if old is None else json.dumps(old, sort_keys=True, ensure_ascii=False),
        new_value=None if new is None else json.dumps(new, sort_keys=True, ensure_ascii=False),
        summary=summary[:300],
        visible_to_child=visible_to_child,
    )
    db.add(row)
    return row


def audit_to_dict(row: Audit, *, for_child: bool) -> dict:
    """Child accounts never see IP addresses or raw JSON blobs, only the readable summary."""
    out = {"ts": row.ts, "by": row.actor_name, "summary": row.summary, "action": row.action}
    if not for_child:
        out.update(ip=row.ip, target_type=row.target_type, target_id=row.target_id,
                   old_value=json.loads(row.old_value) if row.old_value else None,
                   new_value=json.loads(row.new_value) if row.new_value else None)
    return out
