"""Demo data. Passwords come from env vars or are generated and printed ONCE; never committed."""
from __future__ import annotations

import os
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import security
from .config import Settings
from .models import Child, Parent
from .services.children import create_child, create_child_login
from .timeutil import utcnow

DEMO_EMAIL = "demo.parent@example.com"
DEMO_CHILD_LOGIN = "demokid"


def seed_demo(db: Session, settings: Settings) -> dict:
    """Idempotent. Returns the credentials that were created (empty dict if already seeded)."""
    if db.scalars(select(Parent).where(Parent.login == DEMO_EMAIL)).first():
        return {}
    pw = os.environ.get("OPENGUARD_DEMO_PASSWORD") or secrets.token_urlsafe(12)
    err = security.validate_password(pw, DEMO_EMAIL)
    if err:
        raise ValueError(f"OPENGUARD_DEMO_PASSWORD rejected: {err}")
    parent = Parent(login=DEMO_EMAIL, display_name="Demo Parent", role="parent",
                    password_hash=security.hash_password(pw), created_at=utcnow())
    db.add(parent)
    db.flush()
    child: Child = create_child(db, settings, parent, "Demo Kid", 9, "seed")
    kid_pw = os.environ.get("OPENGUARD_DEMO_CHILD_PASSWORD") or secrets.token_urlsafe(12)
    create_child_login(db, parent, child, DEMO_CHILD_LOGIN, kid_pw, "Demo Kid", "seed")
    db.commit()
    return {"parent_login": DEMO_EMAIL, "parent_password": pw, "child_id": child.id,
            "child_login": DEMO_CHILD_LOGIN, "child_password": kid_pw}


def create_admin(db: Session, email: str, password: str) -> Parent:
    err = security.validate_password(password, email)
    if err:
        raise ValueError(err)
    login = email.strip().lower()
    if db.scalars(select(Parent).where(Parent.login == login)).first():
        raise ValueError("an account with this login already exists")
    admin = Parent(login=login, display_name="Administrator", role="admin",
                   password_hash=security.hash_password(password), created_at=utcnow())
    db.add(admin)
    db.commit()
    return admin
