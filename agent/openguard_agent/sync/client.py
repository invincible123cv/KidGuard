"""Sync client (agent side of docs/protocol.md sections 3-5).

* enroll()            POST /enroll                      (CLI, once)
* heartbeat()         every 60 s: state + used quota -> latest policy version, pending commands, notices
* fetch_policy()      GET /policy with If-None-Match; HMAC verified by the engine, tampered policy rejected
* upload_events()     outbox -> POST /events in idempotent batches
* token refresh       access token 15 min; refresh token rotated; 403 device_revoked => the device is unenrolled
* offline             any network error just means "offline": the engine keeps enforcing the cached policy and counting.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import platform
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..config import HEARTBEAT_SECONDS
from ..engine import Engine
from ..events import iso_utc
from .api import ApiClient, ApiResponse, NetworkError, PinError

log = logging.getLogger("openguard.sync")


def device_fingerprint() -> str:
    """Stable id of this machine: sha256(machine id + host name).  Not reversible, not personal data."""
    mid = ""
    try:
        if os.name == "nt":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
                mid = winreg.QueryValueEx(k, "MachineGuid")[0]
        elif os.path.exists("/etc/machine-id"):
            mid = open("/etc/machine-id").read().strip()
    except OSError:
        pass
    return hashlib.sha256(f"{mid}|{socket.gethostname()}".encode()).hexdigest()


def parse_rfc3339(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def enroll(api: ApiClient, code: str, agent_version: str = "1.0.0") -> Dict[str, Any]:
    """Raises NetworkError / ValueError(message).  The code is the parent's recorded consent."""
    r = api.request("POST", "/api/v1/enroll", {
        "code": code.strip().upper().replace("-", "").replace(" ", ""),
        "fingerprint": device_fingerprint(), "hostname": socket.gethostname()[:60],
        "os": f"{platform.system()} {platform.release()}"[:60], "agent_version": agent_version})
    if not r.ok:
        raise ValueError({"invalid_code": "The pairing code is wrong.", "code_expired": "The pairing code has expired. Ask your parent for a new one.",
                          "rate_limited": "Too many tries. Wait a few minutes."}.get(r.error, f"Enrollment failed ({r.status} {r.error})."))
    return r.data


class SyncClient:
    def __init__(self, engine: Engine, api: ApiClient) -> None:
        self.engine, self.store, self.api = engine, engine.store, api
        self._access: Optional[str] = None
        self._access_exp = 0.0                       # monotonic
        self._acked: List[str] = []
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._fetch_policy = threading.Event()
        self.ws_connected = False
        self.fast_poll = False                       # set when WebSocket is unavailable
        engine.wake_sync = self.wake
        engine.request_policy_fetch = self._fetch_policy.set
        self.stats = {"heartbeats": 0, "failures": 0, "events_uploaded": 0}

    def wake(self) -> None:
        self._wake.set()

    # ------------------------------------------------------------------ tokens
    def _refresh(self) -> bool:
        rt = self.store.get_secret("refresh_token")
        if not rt:
            return False
        r = self.api.request("POST", "/api/v1/token/refresh", {"device_id": self.engine.device_id, "refresh_token": rt})
        if r.ok:
            self.store.set_secret("refresh_token", r.data["refresh_token"])
            self._access = r.data["access_token"]
            self._access_exp = time.monotonic() + int(r.data.get("access_expires_in", 900)) - 30
            return True
        if r.status == 403 and r.error == "device_revoked":
            self.engine.unenroll("revoked")
        else:
            log.warning("token refresh failed: %s %s", r.status, r.error)
        return False

    def access_token(self) -> Optional[str]:
        with self._lock:
            if self._access and time.monotonic() < self._access_exp:
                return self._access
            return self._access if self._refresh() else None

    def _call(self, method: str, path: str, body: Optional[Dict] = None, headers: Optional[Dict] = None) -> Optional[ApiResponse]:
        """Authenticated call with one transparent refresh on 401.  Returns None when unauthenticated/offline."""
        tok = self.access_token()
        if not tok:
            return None
        r = self.api.request(method, path, body, tok, headers)
        if r.status == 401:
            self._access_exp = 0
            tok = self.access_token()
            if not tok:
                return None
            r = self.api.request(method, path, body, tok, headers)
        if r.status == 403 and r.error == "device_revoked":
            self.engine.unenroll("revoked")
            return None
        return r

    # ------------------------------------------------------------------ operations
    def heartbeat(self) -> bool:
        if self.engine.unmanaged_reason or self.engine.policy_key is None:
            return False
        body = self.engine.heartbeat_body()
        with self._lock:
            body["acked_commands"], self._acked = self._acked[:50], self._acked[50:]
        t0 = time.monotonic()
        try:
            r = self._call("POST", "/api/v1/heartbeat", body)
        except NetworkError as e:
            self._on_failure(e, body["acked_commands"])
            return False
        rtt = time.monotonic() - t0
        if r is None or not r.ok:
            with self._lock:
                self._acked = body["acked_commands"] + self._acked
            if r is not None:
                log.warning("heartbeat rejected: %s %s", r.status, r.error)
            self.engine.sync_failed()
            return False
        d = r.data
        self.stats["heartbeats"] += 1
        self.engine.note_contact()
        try:
            self.engine.server_time(parse_rfc3339(d["server_time"]), rtt)
        except (KeyError, ValueError):
            pass
        for cmd in d.get("commands", []):
            self._apply_command(cmd)
        for n in d.get("notices", []):
            self._apply_notice(n)
        pv = int(d.get("policy_version", 0) or 0)
        cur = self.engine.policy.version if self.engine.policy else 0
        if pv > cur:
            self.fetch_policy()
        return True

    def _apply_command(self, cmd: Dict[str, Any]) -> None:
        t0 = self.engine.clock.now()
        ok, why = self.engine.handle_command(cmd)
        if ok:
            with self._lock:
                if cmd.get("id") and cmd["id"] not in self._acked:
                    self._acked.append(cmd["id"])
            try:
                lat = t0 - parse_rfc3339(cmd["issued_at"])
                log.info("command %s applied (%s); dashboard-click->applied %.2fs", cmd.get("cmd"), why, lat)
            except Exception:
                pass
        else:
            log.warning("command %s rejected: %s", cmd.get("cmd"), why)

    def _apply_notice(self, n: Dict[str, Any]) -> None:
        try:
            if self.store.add_notice(str(n["id"]), str(n.get("ts", "")), str(n["text"])):
                self.engine.notify("Message from your parent", str(n["text"])[:300], "info")
        except KeyError:
            pass

    def fetch_policy(self) -> bool:
        cur = self.engine.policy.version if self.engine.policy else 0
        try:
            r = self._call("GET", "/api/v1/policy", headers={"If-None-Match": f'"{cur}"'})
        except NetworkError as e:
            self._on_failure(e)
            return False
        if r is None:
            return False
        if r.status == 304:
            return True
        if not r.ok:
            return False
        accepted = self.engine.accept_policy(r.data)
        if accepted:
            self.fetch_rule_changes()
        return accepted

    def fetch_rule_changes(self) -> None:
        try:
            r = self._call("GET", "/api/v1/rule-changes?limit=50")
        except NetworkError:
            return
        if r is not None and r.ok and isinstance(r.data, list):
            self.store.replace_rule_changes(r.data)

    def upload_events(self, max_batches: int = 20) -> int:
        sent = 0
        for _ in range(max_batches):
            nb = self.store.next_batch(200)
            if nb is None:
                break
            bid, events = nb
            try:
                r = self._call("POST", "/api/v1/events", {"batch_id": bid, "events": events}, {"Idempotency-Key": bid})
            except NetworkError as e:
                self._on_failure(e)
                break
            if r is None:
                break
            if r.ok:
                self.store.ack_batch(bid)
                sent += len(events)
                self.stats["events_uploaded"] += len(events)
            elif r.status in (400, 422):                 # the server will never accept this exact batch: drop it, do not loop forever
                log.error("batch %s rejected by the server (%s %s): dropped", bid, r.status, r.error)
                self.store.ack_batch(bid)
            else:
                break
        return sent

    def uninstall_authorize(self, email: str, password: str, totp: Optional[str] = None) -> Tuple[bool, str]:
        try:
            r = self._call("POST", "/api/v1/agent/uninstall-authorize", {"email": email, "password": password, "totp": totp})
        except NetworkError:
            return False, "The parent's server cannot be reached. Connect to the internet, or ask an administrator to uninstall."
        if r is None:
            return False, "This computer is not connected to the parent's server."
        if r.ok:
            self.upload_events()
            return True, "ok"
        return False, {401: "Email or password is wrong.", 403: "This account does not manage this computer.", 429: "Too many tries. Wait a few minutes."}.get(r.status, "Not allowed.")

    # ------------------------------------------------------------------ loop
    def _on_failure(self, e: Exception, acked: Optional[List[str]] = None) -> None:
        self.stats["failures"] += 1
        self.engine.sync_failed()
        if acked:
            with self._lock:
                self._acked = acked + self._acked
        if isinstance(e, PinError):
            log.error("SERVER CERTIFICATE DOES NOT MATCH THE PIN - refusing the connection: %s", e)
        else:
            log.info("offline: %s", e)

    def cycle(self) -> bool:
        ok = self.heartbeat()
        if self._fetch_policy.is_set():
            self._fetch_policy.clear()
            self.fetch_policy()
        if ok:
            self.upload_events()
        return ok

    def run(self, stop: threading.Event) -> None:
        failures = 0
        while not stop.is_set():
            try:
                ok = self.cycle() if self.engine.policy_key else False
            except Exception:
                log.exception("sync cycle failed")
                ok = False
            failures = 0 if ok else min(failures + 1, 6)
            base = 10 if (self.fast_poll and ok) else HEARTBEAT_SECONDS
            delay = base if ok else min(HEARTBEAT_SECONDS, 5 * 2 ** failures)
            self._wake.wait(delay)
            self._wake.clear()
