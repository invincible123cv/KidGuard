"""In-memory registry of connected agents (WebSocket). One connection per device.

push() is thread-safe: FastAPI runs sync endpoints in a thread pool, so it schedules the
send on the event loop captured at startup (bind_loop). Returns False when the device is
offline - the command then simply waits for the next heartbeat.
"""
from __future__ import annotations

import asyncio
import logging
import threading
from typing import Any, Callable

from ..timeutil import to_iso, utcnow

log = logging.getLogger("openguard.hub")


class Hub:
    def __init__(self) -> None:
        self._conns: dict[str, Any] = {}
        self._lock = threading.Lock()
        self.loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        self.loop = loop

    async def register(self, device_id: str, ws: Any) -> None:
        with self._lock:
            old = self._conns.get(device_id)
            self._conns[device_id] = ws
        if old is not None and old is not ws:
            try:
                await old.close(code=1000)
            except Exception:  # noqa: BLE001
                pass

    def unregister(self, device_id: str, ws: Any) -> None:
        with self._lock:
            if self._conns.get(device_id) is ws:
                del self._conns[device_id]

    def is_connected(self, device_id: str) -> bool:
        with self._lock:
            return device_id in self._conns

    def push(self, device_id: str, message: dict, on_sent: Callable[[str, Any], None] | None = None) -> bool:
        with self._lock:
            ws = self._conns.get(device_id)
        if ws is None or self.loop is None or self.loop.is_closed():
            return False
        asyncio.run_coroutine_threadsafe(self._send(device_id, ws, message, on_sent), self.loop)
        return True

    async def _send(self, device_id: str, ws: Any, message: dict, on_sent) -> None:
        now = utcnow()
        payload = dict(message, sent_at=to_iso(now))       # sent_at is NOT covered by the command signature
        try:
            await ws.send_json(payload)
        except Exception as exc:  # noqa: BLE001 - connection died; heartbeat will deliver
            log.info("push to %s failed: %s", device_id, exc)
            self.unregister(device_id, ws)
            return
        if on_sent is not None and "id" in message:
            try:
                await asyncio.to_thread(on_sent, message["id"], now)
            except Exception:  # noqa: BLE001
                log.exception("on_sent callback failed")

    def disconnect(self, device_id: str) -> None:
        with self._lock:
            ws = self._conns.pop(device_id, None)
        if ws is not None and self.loop is not None and not self.loop.is_closed():
            asyncio.run_coroutine_threadsafe(ws.close(code=1000), self.loop)
