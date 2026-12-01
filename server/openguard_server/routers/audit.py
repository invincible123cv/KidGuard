"""Audit log: parents see everything for their child; the child_view role sees the readable
rule-change log only (no IP addresses, no raw JSON)."""
from __future__ import annotations

from fastapi import APIRouter

from ..deps import Account, DbDep
from ..models import Audit
from ..services import access
from ..services.audit import audit_to_dict
from ..timeutil import to_iso

router = APIRouter(prefix="/api/v1/parent", tags=["parent: audit"])


@router.get("/children/{child_id}/audit")
def child_audit(child_id: str, account: Account, db: DbDep, limit: int = 100):
    child = access.get_child_for(db, account, child_id)
    stmt = access.audit_visible_stmt(account, child).order_by(Audit.ts.desc(), Audit.id.desc()).limit(max(1, min(limit, 500)))
    out = []
    for row in db.scalars(stmt):
        d = audit_to_dict(row, for_child=account.role == "child_view")
        d["ts"] = to_iso(row.ts)
        out.append(d)
    return out
