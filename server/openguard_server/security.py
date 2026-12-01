"""Security primitives (framework-free): passwords, lockout, rate limiting,
pairing codes, access/refresh tokens, CSRF helpers, origin check.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from typing import Callable
from urllib.parse import urlsplit

from .crypto import b64u, b64u_decode

try:  # preferred: Argon2id
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

    _ARGON: "PasswordHasher | None" = PasswordHasher()
except Exception:  # noqa: BLE001 - argon2-cffi not installed
    _ARGON = None

# ---------------------------------------------------------------- passwords --
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 256
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1


def validate_password(password: str, login: str = "") -> str | None:
    """Return an error message or None when the password is acceptable."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return "Password is too long."
    if not password.strip():
        return "Password cannot be only spaces."
    low = password.lower()
    if login and (low == login.lower() or low == login.lower().split("@")[0]):
        return "Password must not be the same as your login."
    if len(set(password)) < 4:
        return "Password is too repetitive."
    return None


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          dklen=32, maxmem=128 * 1024 * 1024)


def hash_password(password: str) -> str:
    if _ARGON is not None:
        return _ARGON.hash(password)
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_password(stored: str, password: str) -> bool:
    try:
        if stored.startswith("$argon2"):
            if _ARGON is None:
                return False
            try:
                return bool(_ARGON.verify(stored, password))
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False
        if stored.startswith("scrypt$"):
            _, n, r, p, salt_b64, hash_b64 = stored.split("$")
            n, r, p = int(n), int(r), int(p)
            if n > 2 ** 20 or r > 16 or p > 4:  # refuse absurd parameters
                return False
            expected = base64.b64decode(hash_b64)
            got = _scrypt(password, base64.b64decode(salt_b64), n, r, p)
            return hmac.compare_digest(expected, got)
    except Exception:  # noqa: BLE001 - malformed hash must never raise
        return False
    return False


# A syntactically valid hash used to burn the same CPU for unknown logins
# (timing-safe user enumeration defence). Generated at import, never stored.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# ------------------------------------------------------------------ lockout --
MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15


def is_locked(locked_until: datetime | None, now: datetime) -> bool:
    return locked_until is not None and locked_until > now


def register_failure(failed: int, locked_until: datetime | None, now: datetime):
    """Return (failed_count, locked_until) after one more failed attempt."""
    if is_locked(locked_until, now):
        return failed, locked_until
    failed += 1
    if failed >= MAX_FAILED_LOGINS:
        return 0, now + timedelta(minutes=LOCK_MINUTES)
    return failed, None


def register_success():
    return 0, None


# ------------------------------------------------------------- rate limiter --
class RateLimiter:
    """In-memory sliding-window limiter, thread-safe."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: float) -> bool:
        """Record an attempt. Returns False when the limit is exceeded."""
        now = self._clock()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 10000:  # opportunistic cleanup
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= now - window]:
                    self._hits.pop(k, None)
            return True

    def retry_after(self, key: str, window: float) -> int:
        now = self._clock()
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return 0
            return max(1, int(q[0] + window - now) + 1)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


# ----------------------------------------------------------- pairing codes --
PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0 O 1 I
PAIRING_LENGTH = 8
PAIRING_TTL_MINUTES = 10


def generate_pairing_code() -> str:
    return "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(PAIRING_LENGTH))


def normalize_pairing_code(raw: str) -> str | None:
    if not isinstance(raw, str):
        return None
    code = raw.strip().upper().replace("-", "").replace(" ", "")
    if len(code) != PAIRING_LENGTH or any(c not in PAIRING_ALPHABET for c in code):
        return None
    return code


def hash_pairing_code(code: str, pepper: bytes) -> str:
    return hmac.new(pepper, b"pairing:" + code.encode("ascii"), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ tokens --
ACCESS_TTL_SECONDS = 900


class TokenError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code  # "unauthorized" | "token_expired"


def make_access_token(key: bytes, device_id: str, *, now: int | None = None,
                      ttl: int = ACCESS_TTL_SECONDS) -> str:
    now = int(time.time()) if now is None else now
    payload = {"sub": device_id, "typ": "access", "exp": now + ttl, "jti": secrets.token_hex(8)}
    p = b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = b64u(hmac.new(key, p.encode("ascii"), hashlib.sha256).digest())
    return f"og1.{p}.{sig}"


def verify_access_token(key: bytes, token: str, *, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    try:
        prefix, p, sig = token.split(".")
        if prefix != "og1":
            raise TokenError("unauthorized")
        expected = b64u(hmac.new(key, p.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, sig):
            raise TokenError("unauthorized")
        claims = json.loads(b64u_decode(p))
    except TokenError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise TokenError("unauthorized") from exc
    if claims.get("typ") != "access" or not isinstance(claims.get("sub"), str):
        raise TokenError("unauthorized")
    if not isinstance(claims.get("exp"), int) or claims["exp"] <= now:
        raise TokenError("token_expired")
    return claims


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(32)  # 43 chars


def hash_token(token: str) -> str:
    """SHA-256 for high-entropy random tokens (refresh, session)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


# --------------------------------------------------------------------- CSRF --
def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_ok(expected: str | None, supplied: str | None) -> bool:
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))


def origin_ok(origin: str | None, host: str | None) -> bool:
    """Same-origin check for unsafe requests (defence in depth next to CSRF tokens).

    A missing Origin header (non-browser clients, some same-origin navigations) passes;
    the CSRF token is still required separately.
    """
    if origin is None:
        return True
    if origin == "null" or not host:
        return False
    try:
        return urlsplit(origin).netloc.lower() == host.lower()
    except ValueError:
        return False
