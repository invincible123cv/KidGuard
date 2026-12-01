"""Small JSON-over-HTTPS client (stdlib only) with certificate pinning."""
from __future__ import annotations

import http.client
import json
import os
import ssl
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from .pinning import PinnedHTTPSConnection, PinMismatch


class NetworkError(Exception):
    """Server unreachable / TLS failure / timeout - treated as 'offline'."""


class PinError(NetworkError):
    """The server certificate does not match the pin.  Never retried with a weaker check."""


@dataclass
class ApiResponse:
    status: int
    data: Any = None
    headers: Dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def error(self) -> str:
        return (self.data or {}).get("error", "") if isinstance(self.data, dict) else ""


class ApiClient:
    def __init__(self, base_url: str, pin: str = "", tofu: bool = False, timeout: float = 15.0) -> None:
        u = urlparse(base_url)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise ValueError("server_url must look like https://host:8443")
        if u.scheme == "http" and os.environ.get("OPENGUARD_ALLOW_HTTP") != "1":
            raise ValueError("plain http is refused (set OPENGUARD_ALLOW_HTTP=1 for local development only)")
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)
        self.base_path = u.path.rstrip("/")
        self.pin, self.tofu, self.timeout = pin, tofu, timeout
        self.learned_pin = ""

    def _conn(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return PinnedHTTPSConnection(self.host, self.port, self.pin, self.tofu, self.timeout)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def request(self, method: str, path: str, body: Optional[Dict] = None, token: str = "",
                headers: Optional[Dict[str, str]] = None) -> ApiResponse:
        h = {"Accept": "application/json", "User-Agent": "OpenGuardKids-Agent/1.0"}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            h["Content-Type"] = "application/json"
        if token:
            h["Authorization"] = "Bearer " + token
        h.update(headers or {})
        conn = self._conn()
        try:
            conn.request(method, self.base_path + path, body=data, headers=h)
            if self.tofu and not self.pin and hasattr(conn, "observed_fingerprint"):
                self.learned_pin = conn.observed_fingerprint
            r = conn.getresponse()
            raw = r.read(4_000_000)
            parsed: Any = None
            if raw:
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except ValueError:
                    parsed = None
            return ApiResponse(r.status, parsed, {k.lower(): v for k, v in r.getheaders()})
        except PinMismatch as e:
            raise PinError(str(e)) from e
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise NetworkError(str(e)) from e
        finally:
            conn.close()

    def ssl_context(self) -> Optional[ssl.SSLContext]:
        from .pinning import make_context, normalize_pin
        return make_context(normalize_pin(self.pin), self.tofu) if self.scheme == "https" else None

    def ws_url(self, path: str) -> str:
        return f"{'wss' if self.scheme == 'https' else 'ws'}://{self.host}:{self.port}{self.base_path}{path}"
