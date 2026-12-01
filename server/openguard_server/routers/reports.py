"""Reports built from pre-aggregated tables (never from raw events)."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse

from ..deps import Account, DbDep
from ..services import access
from ..services import aggregation as ag
from ..services.report_data import build_report, rollup_rows
from ..timeutil import utcnow

router = APIRouter(prefix="/api/v1/parent/children/{child_id}", tags=["parent: reports"])


def _today() -> date:
    return utcnow().date()


@router.get("/reports/usage")
def usage(child_id: str, account: Account, db: DbDep, days: int = 14):
    child = access.get_child_for(db, account, child_id)
    r = build_report(db, child, _today(), max(1, min(days, 90)))
    return {"per_day": r["per_day"], "weeks": r["weeks"], "today_seconds": r["today_seconds"]}


@router.get("/reports/apps")
def apps(child_id: str, account: Account, db: DbDep, days: int = 14):
    child = access.get_child_for(db, account, child_id)
    return build_report(db, child, _today(), max(1, min(days, 90)))["top_apps"]


@router.get("/reports/domains")
def domains(child_id: str, account: Account, db: DbDep, days: int = 14):
    child = access.get_child_for(db, account, child_id)
    return build_report(db, child, _today(), max(1, min(days, 90)))["top_domains"]


@router.get("/reports/blocks")
def blocks(child_id: str, account: Account, db: DbDep, days: int = 14):
    child = access.get_child_for(db, account, child_id)
    return build_report(db, child, _today(), max(1, min(days, 90)))["blocks"]


@router.get("/export.csv", response_class=PlainTextResponse)
def export_csv(child_id: str, account: Account, db: DbDep, days: int = 90):
    child = access.get_child_for(db, account, child_id)
    text = ag.rollups_to_csv(rollup_rows(db, child, max(1, min(days, 90)), _today()))
    return PlainTextResponse(text, media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="openguard-export.csv"'})
