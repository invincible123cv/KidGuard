"""Parent-side authentication: register, login, logout, me, optional TOTP."""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import crypto, security
from ..config import Settings
from ..deps import (SESSION_COOKIE, Account, CsrfDep, DbDep, SettingsDep, client_ip, get_session_pair,
                    rate_limit)
from ..errors import ApiError
from ..models import Parent, WebSession
from ..schemas import AccountOut, LoginIn, LoginOut, RegisterIn, TotpCodeIn
from ..services import totp
from ..services.audit import write_audit
from ..timeutil import utcnow

router = APIRouter(prefix="/api/v1/parent/auth", tags=["parent: auth"])

GENERIC_LOGIN_ERROR = "Invalid credentials, or too many failed attempts (the account is locked for 15 minutes)."


def account_out(a: Parent) -> AccountOut:
    return AccountOut(id=a.id, login=a.login, display_name=a.display_name, role=a.role,
                      child_id=a.child_id, totp_enabled=a.totp_enabled)


def _totp_secret(settings: Settings, a: Parent) -> str | None:
    if not a.totp_secret_enc:
        return None
    return crypto.unseal(settings.master_key, a.totp_secret_enc, b"totp:" + a.id.encode()).decode("ascii")


def create_session(db: Session, settings: Settings, account: Parent, ip: str) -> tuple[str, WebSession]:
    token = security.new_session_token()
    now = utcnow()
    sess = WebSession(id=security.hash_token(token), parent_id=account.id, csrf_token=security.new_csrf_token(),
                      created_at=now, expires_at=now + timedelta(hours=settings.session_hours), ip=ip)
    db.add(sess)
    return token, sess


def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=settings.session_hours * 3600, httponly=True,
                        secure=not settings.dev_insecure_cookies, samesite="lax", path="/")


def authenticate(db: Session, settings: Settings, login: str, password: str, totp_code: str | None, ip: str) -> Parent:
    """Shared by the JSON API and the HTML form. Raises ApiError(401) with ONE generic message.

    Timing-safe: an unknown login still burns a password hash. Lockout: 5 failures -> 15 minutes."""
    now = utcnow()
    login_norm = login.strip().lower()
    acct = db.scalars(select(Parent).where(Parent.login == login_norm)).first()
    if acct is None or acct.disabled:
        security.verify_password(security.DUMMY_HASH, password)
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)
    if security.is_locked(acct.locked_until, now):
        security.verify_password(security.DUMMY_HASH, password)
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)

    ok = security.verify_password(acct.password_hash, password)
    if ok and acct.totp_enabled:
        secret = _totp_secret(settings, acct)
        ok = bool(totp_code) and secret is not None and totp.verify(secret, totp_code)
    if not ok:
        acct.failed_logins, acct.locked_until = security.register_failure(acct.failed_logins, acct.locked_until, now)
        locked_now = acct.locked_until is not None and acct.locked_until > now
        write_audit(db, actor=acct, ip=ip, action="auth.login_failed", summary="Failed login"
                    + (" (account locked)" if locked_now else ""))
        db.commit()
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)
    acct.failed_logins, acct.locked_until = security.register_success()
    acct.last_login_at = now
    return acct


@router.post("/register", response_model=LoginOut, status_code=201, dependencies=[Depends(rate_limit("register"))])
def register(body: RegisterIn, request: Request, response: Response, db: DbDep, settings: SettingsDep):
    if not settings.allow_registration:
        raise ApiError(403, "forbidden", "registration is disabled")
    if not security.origin_ok(request.headers.get("origin"), request.headers.get("host")):
        raise ApiError(403, "csrf_failed", "cross-origin request refused")
    login = body.email.strip().lower()
    err = security.validate_password(body.password, login)
    if err:
        raise ApiError(422, "invalid_request", err)
    if db.scalars(select(Parent).where(Parent.login == login)).first():
        raise ApiError(409, "conflict", "an account with this email already exists")
    acct = Parent(login=login, display_name=body.display_name.strip(), password_hash=security.hash_password(body.password),
                  role="parent", created_at=utcnow())
    db.add(acct)
    db.flush()
    ip = client_ip(request, settings)
    write_audit(db, actor=acct, ip=ip, action="auth.register", target_type="parent", target_id=acct.id,
                summary="Account created")
    token, sess = create_session(db, settings, acct, ip)
    db.commit()
    set_session_cookie(response, settings, token)
    return LoginOut(account=account_out(acct), csrf_token=sess.csrf_token)


@router.post("/login", response_model=LoginOut, dependencies=[Depends(rate_limit("login"))])
def login(body: LoginIn, request: Request, response: Response, db: DbDep, settings: SettingsDep):
    if not security.origin_ok(request.headers.get("origin"), request.headers.get("host")):
        raise ApiError(403, "csrf_failed", "cross-origin request refused")
    ip = client_ip(request, settings)
    acct = authenticate(db, settings, body.login, body.password, body.totp, ip)
    token, sess = create_session(db, settings, acct, ip)
    write_audit(db, actor=acct, ip=ip, action="auth.login", summary="Logged in")
    db.commit()
    set_session_cookie(response, settings, token)
    return LoginOut(account=account_out(acct), csrf_token=sess.csrf_token)


@router.post("/logout", status_code=204, dependencies=[CsrfDep])
def logout(db: DbDep, pair: Annotated[tuple, Depends(get_session_pair)]):
    sess, _ = pair
    db_sess = db.get(WebSession, sess.id)       # server-side logout: the row is deleted
    if db_sess is not None:
        db.delete(db_sess)
        db.commit()
    resp = Response(status_code=204)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@router.get("/me", response_model=LoginOut)
def me(pair: Annotated[tuple, Depends(get_session_pair)]):
    sess, acct = pair
    return LoginOut(account=account_out(acct), csrf_token=sess.csrf_token)


# ------------------------------------------------------------ optional TOTP --
@router.post("/totp/setup", dependencies=[CsrfDep])
def totp_setup(account: Account, db: DbDep, settings: SettingsDep):
    if account.role != "parent":
        raise ApiError(403, "forbidden", "not available for this account")
    secret = totp.new_secret()
    account.totp_secret_enc = crypto.seal(settings.master_key, secret.encode("ascii"), b"totp:" + account.id.encode())
    account.totp_enabled = False
    db.commit()
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, account.login)}


@router.post("/totp/enable", dependencies=[CsrfDep])
def totp_enable(body: TotpCodeIn, account: Account, request: Request, db: DbDep, settings: SettingsDep):
    secret = _totp_secret(settings, account)
    if secret is None or not totp.verify(secret, body.code):
        raise ApiError(422, "invalid_request", "that code is not correct")
    account.totp_enabled = True
    write_audit(db, actor=account, ip=client_ip(request, settings), action="auth.totp_enable", summary="Two-factor enabled")
    db.commit()
    return {"totp_enabled": True}


@router.post("/totp/disable", dependencies=[CsrfDep])
def totp_disable(body: TotpCodeIn, account: Account, request: Request, db: DbDep, settings: SettingsDep):
    secret = _totp_secret(settings, account)
    if not account.totp_enabled or secret is None or not totp.verify(secret, body.code):
        raise ApiError(422, "invalid_request", "that code is not correct")
    account.totp_enabled = False
    account.totp_secret_enc = None
    write_audit(db, actor=account, ip=client_ip(request, settings), action="auth.totp_disable", summary="Two-factor disabled")
    db.commit()
    return {"totp_enabled": False}
