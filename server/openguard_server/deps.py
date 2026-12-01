"""FastAPI dependencies: DB session, settings, current account (cookie session), CSRF,
current device (Bearer token), rate limiting."""
from __future__ import annotations

from typing import Annotated, Iterator

from fastapi import Depends, Request
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session

from . import security
from .config import Settings
from .errors import ApiError
from .models import Device, Parent, WebSession
from .timeutil import utcnow

SESSION_COOKIE = "og_session"
# Registers an "Authorize" box in Swagger UI where the CSRF token from /auth/login can be pasted.
csrf_header_scheme = APIKeyHeader(name="X-CSRF-Token", auto_error=False, scheme_name="CSRFToken")


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    db: Session = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


SettingsDep = Annotated[Settings, Depends(get_settings)]
DbDep = Annotated[Session, Depends(get_db)]


def client_ip(request: Request, settings: Settings | None = None) -> str:
    settings = settings or request.app.state.settings
    if settings.trust_proxy:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()[:45]
    return (request.client.host if request.client else "unknown")[:45]


def rate_limit(bucket: str):
    """Dependency factory: per-IP sliding window using settings.rate_limits[bucket]."""
    def dep(request: Request, settings: SettingsDep) -> None:
        limit, window = settings.rate_limits[bucket]
        limiter: security.RateLimiter = request.app.state.limiter
        key = f"{bucket}:{client_ip(request, settings)}"
        if not limiter.hit(key, limit, window):
            raise ApiError(429, "rate_limited", "too many requests, slow down",
                           headers={"Retry-After": str(limiter.retry_after(key, window))})
    return dep


# --------------------------------------------------------------- dashboard auth
def load_session(db: Session, cookie: str | None) -> tuple[WebSession, Parent] | None:
    if not cookie:
        return None
    sess = db.get(WebSession, security.hash_token(cookie))
    if sess is None or sess.expires_at <= utcnow():
        return None
    acct = db.get(Parent, sess.parent_id)
    if acct is None or acct.disabled:
        return None
    return sess, acct


def get_session_pair(request: Request, db: DbDep) -> tuple[WebSession, Parent]:
    pair = load_session(db, request.cookies.get(SESSION_COOKIE))
    if pair is None:
        raise ApiError(401, "unauthorized", "please log in")
    request.state.web_session = pair[0]
    return pair


def get_optional_pair(request: Request, db: DbDep) -> tuple[WebSession, Parent] | None:
    pair = load_session(db, request.cookies.get(SESSION_COOKIE))
    if pair:
        request.state.web_session = pair[0]
    return pair


def current_account(pair: Annotated[tuple[WebSession, Parent], Depends(get_session_pair)]) -> Parent:
    return pair[1]


Account = Annotated[Parent, Depends(current_account)]


def require_parent(account: Account) -> Parent:
    """Writes: only role 'parent'. child_view is read-only; admin owns no children."""
    if account.role != "parent":
        raise ApiError(403, "forbidden", "read-only account")
    return account


ParentOnly = Annotated[Parent, Depends(require_parent)]


async def csrf_guard(request: Request, pair: Annotated[tuple[WebSession, Parent], Depends(get_session_pair)],
                     header_token: Annotated[str | None, Depends(csrf_header_scheme)]) -> None:
    """CSRF protection for every state-changing dashboard/API request:
    same-origin check + per-session token (X-CSRF-Token header or csrf_token form field)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if not security.origin_ok(request.headers.get("origin"), request.headers.get("host")):
        raise ApiError(403, "csrf_failed", "cross-origin request refused")
    supplied = header_token
    if supplied is None and "form" in (request.headers.get("content-type") or ""):
        form = await request.form()
        value = form.get("csrf_token")
        supplied = value if isinstance(value, str) else None
    if not security.csrf_ok(pair[0].csrf_token, supplied):
        raise ApiError(403, "csrf_failed", "missing or invalid CSRF token")


CsrfDep = Depends(csrf_guard)


# ---------------------------------------------------------------- agent auth --
def current_device(request: Request, db: DbDep, settings: SettingsDep) -> Device:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise ApiError(401, "unauthorized", "bearer token required")
    try:
        claims = security.verify_access_token(settings.token_key, auth[7:].strip())
    except security.TokenError as exc:
        raise ApiError(401, exc.code, "invalid or expired token") from exc
    device = db.get(Device, claims["sub"])
    if device is None:
        raise ApiError(401, "unauthorized", "unknown device")
    if device.revoked_at is not None:
        raise ApiError(403, "device_revoked", "this device was removed")
    return device


DeviceDep = Annotated[Device, Depends(current_device)]
