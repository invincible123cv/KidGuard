"""WebSocket channel for urgent commands (target: dashboard click -> applied on the PC in < 5 s).

Uses the `websockets` package (sync client).  If it is not installed the agent still works: SyncClient.fast_poll shortens
the heartbeat interval to 10 s.  Reconnect with exponential back-off + jitter; the server closes the socket when the
access token expires, so we simply reconnect with a refreshed token.  Pin check: the TLS certificate is compared with the
pin right after the handshake.
"""
from __future__ import annotations

import json
import logging
import random
import threading
from typing import Any, Dict, Optional

from ..events import iso_utc
from .api import NetworkError
from .client import SyncClient
from .pinning import PinMismatch, check_pin, normalize_pin

log = logging.getLogger("openguard.ws")

try:
    from websockets.sync.client import connect as ws_connect
    WS_AVAILABLE = True
except Exception:                                    # pragma: no cover
    ws_connect = None
    WS_AVAILABLE = False


def handle_message(sync: SyncClient, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Pure message handler (unit-tested without a socket).  Returns the reply to send, if any."""
    t = msg.get("type")
    if t == "command":
        sync._apply_command(msg)
        ok = bool(msg.get("id")) and msg["id"] in sync._acked
        if ok:
            with sync._lock:
                try:
                    sync._acked.remove(msg["id"])             # acked right now over the socket; do not repeat in the heartbeat
                except ValueError:
                    pass
            return {"type": "ack", "id": msg["id"], "applied_at": iso_utc(sync.engine.clock.now())}
        return None
    if t == "notice":
        sync._apply_notice(msg)
        return None
    if t == "pong":
        return None
    return None


class WsClient:
    def __init__(self, sync: SyncClient) -> None:
        self.sync = sync
        self._stop = threading.Event()

    def run(self, stop: threading.Event) -> None:
        if not WS_AVAILABLE:
            log.warning("`websockets` is not installed: using 10 s polling instead of the push channel")
            self.sync.fast_poll = True
            return
        delay = 1.0
        while not stop.is_set():
            try:
                if self.sync.engine.policy_key and not self.sync.engine.unmanaged_reason:
                    self._session(stop)
                    delay = 1.0
            except PinMismatch as e:
                log.error("WebSocket: certificate pin mismatch, refusing: %s", e)
            except Exception as e:
                log.info("websocket closed: %r", e)
            self.sync.ws_connected = False
            stop.wait(delay + random.random())
            delay = min(60.0, delay * 2)

    def _session(self, stop: threading.Event) -> None:
        tok = self.sync.access_token()
        if not tok:
            raise NetworkError("no access token")
        api = self.sync.api
        url = api.ws_url("/api/v1/ws")
        kwargs: Dict[str, Any] = {"additional_headers": {"Authorization": "Bearer " + tok}, "open_timeout": 10, "max_size": 1 << 20}
        if url.startswith("wss"):
            kwargs["ssl"] = api.ssl_context()
        with ws_connect(url, **kwargs) as ws:
            if url.startswith("wss"):
                check_pin(ws.socket, normalize_pin(api.pin)) if api.pin else None
            self.sync.ws_connected = True
            self.sync.fast_poll = False
            log.info("websocket connected")
            self.sync.wake()                                   # pull anything that is already pending
            while not stop.is_set():
                try:
                    raw = ws.recv(timeout=25)
                except TimeoutError:
                    ws.send(json.dumps({"type": "ping"}))     # keep-alive (server closes after 90 s of silence)
                    continue
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                reply = handle_message(self.sync, msg)
                if reply:
                    ws.send(json.dumps(reply))
