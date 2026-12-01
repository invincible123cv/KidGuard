"""RFC 6238 TOTP using only the standard library (optional parent 2FA)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def new_secret() -> str:
    """20 random bytes as unpadded base32 (160 bits)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = 6, algo=hashlib.sha1) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_at(secret_b32: str, t: float, step: int = 30, digits: int = 6, algo=hashlib.sha1) -> str:
    return hotp(_key(secret_b32), int(t // step), digits, algo)


def verify(secret_b32: str, code: str, *, now: float | None = None, window: int = 1) -> bool:
    """Accept the current step +/- `window` steps (clock skew)."""
    if not isinstance(code, str) or not code.strip().isdigit():
        return False
    code = code.strip()
    now = time.time() if now is None else now
    ok = False
    for delta in range(-window, window + 1):  # no early exit: constant work
        cand = totp_at(secret_b32, now + delta * 30)
        ok |= hmac.compare_digest(cand, code.zfill(6) if len(code) <= 6 else code)
    return ok


def provisioning_uri(secret_b32: str, account: str, issuer: str = "OpenGuard Kids") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}"
            f"?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30")
