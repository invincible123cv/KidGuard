"""The "connection code": the server address, the one-time pairing code and the certificate pin packed into ONE
string that the parent pastes into the installer. It holds exactly what the pairing page already shows - nothing
more.  The pairing code inside keeps its rules (8 characters, single use, 10 minutes); this is only a convenience
encoding, not a new secret and not a new protocol."""
from __future__ import annotations

import base64
import binascii
import json
import re

PREFIX = "OGK1-"
_PIN = re.compile(r"^sha256:[0-9a-f]{64}$")
_CODE = re.compile(r"^[A-Z0-9]{8}$")


def make_connect_code(server_url: str, pairing_code: str, pin: str) -> str:
    payload = json.dumps({"s": server_url.rstrip("/"), "c": pairing_code, "p": pin}, separators=(",", ":")).encode("utf-8")
    return PREFIX + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def parse_connect_code(text: str) -> dict:
    """Returns {"server": ..., "code": ..., "pin": ...} or raises ValueError (a message safe to show)."""
    text = (text or "").strip()
    if not text.startswith(PREFIX):
        raise ValueError("This is not an OpenGuard connection code.")
    body = text[len(PREFIX):]
    try:
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ValueError("The connection code is damaged - copy it again, completely.") from None
    if not isinstance(data, dict) or set(data) != {"s", "c", "p"} or not all(isinstance(v, str) for v in data.values()):
        raise ValueError("The connection code is damaged - copy it again, completely.")
    server, code, pin = data["s"], data["c"].upper(), data["p"].lower()
    if not server.startswith("https://") or any(c in server for c in " \t\r\n\"'<>"):
        raise ValueError("The connection code has no valid https server address.")
    if not _CODE.match(code) or not _PIN.match(pin):
        raise ValueError("The connection code is damaged - copy it again, completely.")
    return {"server": server, "code": code, "pin": pin}
