"""WebSocket channel for urgent commands (protocol §4).

Auth: Authorization: Bearer <access token> header at the handshake (never in the URL).
The connection is closed when the access token expires; the agent refreshes and reconnects.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time

from fastapi import APIRouter, WebSocket
from starlette.concurrency import run_in_threadpool

from .. import security
from ..models import Device
from ..services import commands as cmds
from ..timeutil import parse_iso, to_iso, utcnow

router = APIRouter()
log = logging.getLogger("openguard.ws")
IDLE_TIMEOUT = 90          # agents ping every ~30 s


def _load_pending(app, device_id: str) -> list[dict] | None:
    """Short DB session in a worker thread. None = unknown/revoked device."""
    settings = app.state.settings
    with app.state.session_factory() as db:
        device = db.get(Device, device_id)
        if device is None or device.revoked_at is not None:
            return None
        out, now = [], utcnow()
        for row in cmds.pending_commands(db, device, now):
            out.append({"type": "command", **cmds.wire_command(settings, device, row)})
            if row.sent_at is None:
                row.sent_at = now
        for n in cmds.due_notices(db, device, now):
            out.append({"type": "notice", **cmds.notice_wire(n)})
        db.commit()
        return out


def _ack(app, device_id: str, command_id: str, applied_at: str | None) -> None:
    with app.state.session_factory() as db:
        device = db.get(Device, device_id)
        if device is None or device.revoked_at is not None:
            return
        applied = None
        if applied_at:
            try:
                applied = parse_iso(applied_at)
            except ValueError:
                applied = None
        if cmds.mark_acked(db, device, command_id, applied):
            db.commit()


@router.websocket("/api/v1/ws")
async def agent_ws(websocket: WebSocket):
    app = websocket.app
    settings = app.state.settings
    auth = websocket.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    try:
        claims = security.verify_access_token(settings.token_key, token)
    except security.TokenError:
        await websocket.close(code=1008)           # rejected during the handshake (HTTP 403)
        return
    device_id = claims["sub"]
    pending = await run_in_threadpool(_load_pending, app, device_id)
    if pending is None:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    hub = app.state.hub
    await hub.register(device_id, websocket)
    try:
        for msg in pending:                         # deliver anything queued while the agent was offline
            await websocket.send_json(dict(msg, sent_at=to_iso(utcnow())))
        deadline = claims["exp"]
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                await websocket.close(code=1000)    # token expired: agent refreshes and reconnects
                break
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=min(remaining, IDLE_TIMEOUT))
            except asyncio.TimeoutError:
                await websocket.close(code=1000)
                break
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            kind = msg.get("type")
            if kind == "ping":
                await websocket.send_json({"type": "pong", "server_time": to_iso(utcnow())})
            elif kind == "ack" and isinstance(msg.get("id"), str):
                await run_in_threadpool(_ack, app, device_id, msg["id"], msg.get("applied_at"))
    except Exception as exc:  # noqa: BLE001 - WebSocketDisconnect and network errors end the loop
        log.debug("ws closed for %s: %s", device_id, exc)
    finally:
        hub.unregister(device_id, websocket)
