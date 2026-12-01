"""Protection of secrets at rest (Phase 7): AES-256-GCM with a data key that is itself protected by Windows DPAPI
(machine scope) - or, off Windows / in development, taken from the OPENGUARD_AGENT_KEY environment variable.
The key is never hard-coded and never stored next to the data in clear text."""
from __future__ import annotations

import base64
import ctypes
import os
import secrets as _secrets
import sys
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

IS_WINDOWS = sys.platform.startswith("win")
_PREFIX = "v1:"


class SecureError(RuntimeError):
    pass


# ---------------------------------------------------------------- DPAPI (Windows only)
if IS_WINDOWS:
    from ctypes import wintypes

    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    CRYPTPROTECT_LOCAL_MACHINE = 0x4

    def _blob_in(data: bytes) -> _BLOB:
        buf = ctypes.create_string_buffer(data, len(data))
        return _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf     # keep buf alive

    def dpapi_protect(data: bytes) -> bytes:
        (blob, _keep) = _blob_in(data)
        out = _BLOB()
        if not _crypt32.CryptProtectData(ctypes.byref(blob), "OpenGuardKids", None, None, None,
                                         CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE, ctypes.byref(out)):
            raise SecureError("CryptProtectData failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(out.pbData)

    def dpapi_unprotect(data: bytes) -> bytes:
        (blob, _keep) = _blob_in(data)
        out = _BLOB()
        if not _crypt32.CryptUnprotectData(ctypes.byref(blob), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
            raise SecureError("CryptUnprotectData failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(out.pbData)
else:
    def dpapi_protect(data: bytes) -> bytes:           # pragma: no cover - not available off Windows
        raise SecureError("DPAPI is only available on Windows")

    dpapi_unprotect = dpapi_protect


class SecretBox:
    """AES-GCM sealing of small secrets (refresh token, policy key).  ``aad`` binds a value to its field name."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise SecureError("data key must be 32 bytes")
        self._aes = AESGCM(key)

    def seal(self, plaintext: bytes, aad: str = "") -> str:
        nonce = _secrets.token_bytes(12)
        ct = self._aes.encrypt(nonce, plaintext, aad.encode())
        return _PREFIX + base64.b64encode(nonce + ct).decode("ascii")

    def open(self, token: str, aad: str = "") -> bytes:
        if not token.startswith(_PREFIX):
            raise SecureError("unknown secret format")
        raw = base64.b64decode(token[len(_PREFIX):])
        try:
            return self._aes.decrypt(raw[:12], raw[12:], aad.encode())
        except Exception as e:
            raise SecureError("cannot decrypt secret (wrong key or tampered data)") from e


def load_or_create_key(data_dir: Path, env: Optional[dict] = None) -> bytes:
    """Return the 32-byte data key.
    1. OPENGUARD_AGENT_KEY (base64) if set - development / non-Windows;
    2. data_dir/datakey.bin: DPAPI-protected on Windows (created on first run);
    3. non-Windows without env var: a 0600 key file (development only)."""
    env = os.environ if env is None else env
    k = env.get("OPENGUARD_AGENT_KEY")
    if k:
        raw = base64.b64decode(k)
        if len(raw) != 32:
            raise SecureError("OPENGUARD_AGENT_KEY must be base64 of 32 bytes")
        return raw
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / "datakey.bin"
    if path.exists():
        blob = path.read_bytes()
        return dpapi_unprotect(blob) if IS_WINDOWS else blob
    key = _secrets.token_bytes(32)
    if IS_WINDOWS:
        path.write_bytes(dpapi_protect(key))
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
    return key
