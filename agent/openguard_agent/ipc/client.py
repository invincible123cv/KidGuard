"""IPC client used by the tray (stdlib only)."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class IpcUnavailable(Exception):
    pass


class IpcClient:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "public" / "ipc.json"

    def _target(self):
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            return int(d["port"]), str(d["token"])
        except (OSError, ValueError, KeyError) as e:
            raise IpcUnavailable("the OpenGuard service is not running") from e

    def _call(self, method: str, path: str, body: Optional[Dict] = None) -> Dict[str, Any]:
        port, token = self._target()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            raw = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=raw, headers={"X-OG-Token": token, "Content-Type": "application/json"})
            r = conn.getresponse()
            data = json.loads(r.read() or b"{}")
            if r.status != 200:
                raise IpcUnavailable(f"service answered {r.status}")
            return data
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise IpcUnavailable(str(e)) from e
        finally:
            conn.close()

    def state(self) -> Dict[str, Any]:
        return self._call("GET", "/v1/state")

    def tray_beat(self, user: str = "") -> None:
        self._call("POST", "/v1/tray", {"user": user})

    def ack(self, ids: List[int]) -> None:
        self._call("POST", "/v1/ack", {"ids": ids})

    def request_more_time(self, minutes: int = 15) -> Dict[str, Any]:
        return self._call("POST", "/v1/request", {"kind": "more_time", "minutes": minutes})

    def request_unblock(self, domain: str) -> Dict[str, Any]:
        return self._call("POST", "/v1/request", {"kind": "domain", "domain": domain})

    def uninstall(self, email: str, password: str, totp: Optional[str] = None) -> Dict[str, Any]:
        return self._call("POST", "/v1/uninstall", {"email": email, "password": password, "totp": totp})
