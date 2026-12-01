"""AES-GCM sealing of secrets at rest + secret loading. Framework-free.

Keys come from an environment variable (production) or from a git-ignored
file under server/.secrets/ that is generated on first run (development).
Nothing is hardcoded in the repository.
"""
from __future__ import annotations

import base64
import logging
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger("openguard.crypto")

SEAL_PREFIX = "v1."


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def decode_key(value: str) -> bytes:
    """Decode a base64 (std or urlsafe) 32-byte key."""
    value = value.strip()
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_")
    except Exception as exc:  # noqa: BLE001
        raise ValueError("key is not valid base64") from exc
    if len(raw) != 32:
        raise ValueError("key must decode to exactly 32 bytes")
    return raw


def load_secret(name: str, env_var: str, secrets_dir: Path) -> bytes:
    """Return a 32-byte secret: env var > file > freshly generated file."""
    env = os.environ.get(env_var)
    if env:
        return decode_key(env)
    path = Path(secrets_dir) / name
    if path.exists():
        return decode_key(path.read_text(encoding="ascii"))
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(base64.b64encode(raw).decode("ascii"))
    log.warning("Generated %s at %s (dev mode). Set %s in production.", name, path, env_var)
    return raw


def generate_key_b64() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> str:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return SEAL_PREFIX + b64u(nonce + ct)


def unseal(key: bytes, token: str, aad: bytes = b"") -> bytes:
    if not token.startswith(SEAL_PREFIX):
        raise ValueError("unknown sealed-value format")
    raw = b64u_decode(token[len(SEAL_PREFIX):])
    if len(raw) < 12 + 16:
        raise ValueError("sealed value too short")
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad or None)


def device_key_aad(device_id: str) -> bytes:
    return b"device-policy-key:" + device_id.encode("ascii")
