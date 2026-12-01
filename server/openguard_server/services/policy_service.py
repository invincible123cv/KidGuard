"""Versioned policies: create, load, sign for a device, default profile."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import crypto, signing
from ..config import Settings
from ..models import Child, Device, Parent, Policy
from ..policy_eval import diff_policies
from ..schemas_core import PolicyEditable, builtin_default_editable
from ..timeutil import to_iso, utcnow
from .audit import write_audit

EDITABLE_KEYS = tuple(PolicyEditable.model_fields.keys())


def load_default_profile(settings: Settings) -> dict:
    """data/default_profile_6_11.json (any subset of the editable fields) merged over the
    built-in profile; falls back to the built-in profile if missing or invalid."""
    base = builtin_default_editable(settings.default_timezone)
    path: Path = settings.data_dir / "default_profile_6_11.json"
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return base
    if not isinstance(loaded, dict):
        return base
    merged = dict(base)
    merged.update({k: v for k, v in loaded.items() if k in EDITABLE_KEYS})
    try:
        return PolicyEditable(**merged).model_dump()
    except ValidationError:
        return base


def latest_policy_row(db: Session, child_id: str) -> Policy | None:
    return db.scalars(select(Policy).where(Policy.child_id == child_id)
                      .order_by(Policy.version.desc()).limit(1)).first()


def policy_content(row: Policy) -> dict:
    return json.loads(row.content_json)


def editable_part(content: dict) -> dict:
    return {k: content[k] for k in EDITABLE_KEYS if k in content}


def create_policy_version(db: Session, *, child: Child, editable: dict[str, Any], by_name: str,
                          actor: Parent | None, ip: str, action: str = "policy.update",
                          visible_to_child: bool = True) -> Policy:
    """Validate, bump the version, store, audit with old/new values. Caller commits."""
    validated = PolicyEditable(**editable).model_dump()
    prev = latest_policy_row(db, child.id)
    old_editable = editable_part(policy_content(prev)) if prev else None
    version = (prev.version + 1) if prev else 1
    content = dict(validated, version=version, child_id=child.id, issued_at=to_iso(utcnow()), set_by=by_name[:80])
    row = Policy(child_id=child.id, version=version, content_json=json.dumps(content, sort_keys=True),
                 created_at=utcnow(), created_by=by_name[:80])
    db.add(row)
    changes = diff_policies(old_editable, validated)
    write_audit(db, actor=actor, ip=ip, action=action, child_id=child.id, target_type="policy",
                target_id=row.id, old=old_editable, new=validated, summary="; ".join(changes),
                visible_to_child=visible_to_child, actor_name=by_name)
    return row


def device_policy_key(settings: Settings, device: Device) -> bytes:
    return crypto.unseal(settings.master_key, device.policy_key_enc, crypto.device_key_aad(device.id))


def signed_policy_for(settings: Settings, db: Session, device: Device) -> dict | None:
    row = latest_policy_row(db, device.child_id)
    if row is None:
        return None
    return signing.sign_policy(policy_content(row), device_policy_key(settings, device))


def next_version_number(db: Session, child_id: str) -> int:
    cur = db.scalar(select(func.max(Policy.version)).where(Policy.child_id == child_id))
    return (cur or 0) + 1
