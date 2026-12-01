"""Local HTTP API for the tray.

Security properties (threat model rows "child as attacker" / "web page attacks localhost"):
* binds to 127.0.0.1 only; Host header must be 127.0.0.1/localhost (blocks DNS rebinding);
* every request needs the per-start random token (blocks cross-site requests from a browser tab);
* the token file lives in public/ (readable by Users) - so the child CAN call these endpoints, therefore they only offer
  child-safe operations: read state, acknowledge notifications, send requests (rate-limited), parent-verified uninstall;
* the tray's reports are NOT used for quota counting (the service reads idle/lock state itself via WTS).
"""
from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Tuple

log = logging.getLogger("openguard.ipc")


class IpcServer:
    def __init__(self, engine, data_dir: Path, port: int = 47653,
                 uninstall: Optional[Callable[[str, str, Optional[str]], Tuple[bool, str]]] = None) -> None:
        self.engine = engine
        self.dir = Path(data_dir) / "public"
        self.port = port
        self.token = secrets.token_urlsafe(32)
        self.uninstall = uninstall
        self._srv: Optional[ThreadingHTTPServer] = None
        self._uninstall_tries: Deque[float] = deque(maxlen=3)

    def start(self) -> None:
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:
                pass

            def _send(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _check(self) -> bool:
                host = (self.headers.get("Host") or "").split(":")[0]
                if host not in ("127.0.0.1", "localhost"):
                    self._send(403, {"error": "bad host"}); return False
                if not secrets.compare_digest(self.headers.get("X-OG-Token", ""), outer.token):
                    self._send(401, {"error": "token"}); return False
                return True

            def _body(self) -> Dict[str, Any]:
                n = min(int(self.headers.get("Content-Length") or 0), 8192)
                try:
                    d = json.loads(self.rfile.read(n) or b"{}")
                    return d if isinstance(d, dict) else {}
                except ValueError:
                    return {}

            def do_GET(self) -> None:
                if not self._check():
                    return
                if self.path == "/v1/state":
                    return self._send(200, outer.engine.public_state())
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                if not self._check():
                    return
                b, e = self._body(), outer.engine
                if self.path == "/v1/tray":
                    e.tray_seen(str(b.get("user", ""))[:100])
                    return self._send(200, {"ok": True})
                if self.path == "/v1/ack":
                    ids = [int(i) for i in b.get("ids", []) if isinstance(i, int)]
                    e.ack_notifications(ids)
                    return self._send(200, {"ok": True})
                if self.path == "/v1/request":
                    kind = b.get("kind")
                    if kind == "more_time":
                        ok, msg = e.request_more_time(int(b.get("minutes", 15)) if isinstance(b.get("minutes", 15), int) else 15)
                    elif kind == "domain":
                        ok, msg = e.request_unblock(str(b.get("domain", "")))
                    else:
                        return self._send(400, {"error": "kind"})
                    return self._send(200, {"ok": ok, "message": msg})
                if self.path == "/v1/uninstall":
                    now = time.monotonic()
                    while outer._uninstall_tries and now - outer._uninstall_tries[0] > 600:
                        outer._uninstall_tries.popleft()
                    if len(outer._uninstall_tries) >= 3:             # a child must not be able to hammer the parent's login
                        return self._send(200, {"ok": False, "message": "Too many tries. Please wait 10 minutes."})
                    outer._uninstall_tries.append(now)
                    if not outer.uninstall:
                        return self._send(200, {"ok": False, "message": "Not available."})
                    ok, msg = outer.uninstall(str(b.get("email", ""))[:200], str(b.get("password", ""))[:200], b.get("totp"))
                    return self._send(200, {"ok": ok, "message": msg})
                self._send(404, {"error": "not found"})

        self._srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        self._srv.daemon_threads = True
        if self.port == 0:
            self.port = self._srv.server_address[1]
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "ipc.json").write_text(json.dumps({"port": self.port, "token": self.token}), encoding="utf-8")
        threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True, name="ipc").start()

    def stop(self) -> None:
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        try:
            (self.dir / "ipc.json").unlink()
        except OSError:
            pass
