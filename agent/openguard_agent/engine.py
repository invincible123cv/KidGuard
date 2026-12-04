"""The agent engine: one tick per second ties everything together.

* trusted clock -> day key / schedule slot (never the OS wall clock)
* real usage counting: only while the managed user's session is active, unlocked and not idle > 5 minutes,
  measured with the monotonic clock; gaps (sleep/hibernate) larger than MAX_TICK_DELTA are never counted
* decisions from screentime.UsageTracker -> lock, warnings, events, notifications
* commands from the parent (lock / unlock / add_minutes / pause / resume / wipe_cache / revoke), verified
* offline expiry rule (docs/protocol.md section 9): fail-static, then fail-open after N days
"""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from . import messages as M
from .clock import TamperRecord, TrustedClock
from .config import (IDLE_LIMIT_SECONDS, MAX_TICK_DELTA, RELOCK_MIN_INTERVAL, TICK_SECONDS, DOMAIN_LOG_DEDUP_SECONDS, AgentConfig)
from .events import Event, EventError, EventFactory, clean_subject, iso_utc
from .policy import Policy, PolicyError, PolicySignatureError, load_verified, parse_policy, default_local_policy, verify_signature, sign
from .screentime import Decision, UsageTracker
from .store import Store
from .winplat import Platform, SessionInfo
from . import schedule as sched

log = logging.getLogger("openguard.engine")
COMMAND_TYPES = {"lock", "unlock", "add_minutes", "pause", "resume", "policy_changed", "wipe_cache", "revoke"}


class Engine:
    def __init__(self, cfg: AgentConfig, store: Store, platform: Platform, clock: TrustedClock,
                 mono: Callable[[], float] = time.monotonic) -> None:
        self.cfg, self.store, self.platform, self.clock = cfg, store, platform, clock
        self._mono = mono
        self._lock = threading.RLock()
        self.version = "1.0.0"

        # identity / enrollment ------------------------------------------------------------------
        ident = store.get_json("identity", {}) or {}
        self.device_id: str = ident.get("device_id", "local")
        self.child_id: str = ident.get("child_id", "local")
        self.child_name: str = ident.get("child_name", "")
        self.unmanaged_reason: str = store.kv_get("unenrolled", "") or ""
        self.policy_key: Optional[bytes] = None

        # policy -----------------------------------------------------------------------------------
        self.policy: Optional[Policy] = None
        self.blocklist = None            # set by runtime (dns.blocklist.Blocklist)
        self.on_policy_applied: List[Callable[[Optional[Policy]], None]] = []
        self.wake_sync: Callable[[], None] = lambda: None
        self.request_policy_fetch: Callable[[], None] = lambda: None
        self.on_unenroll: Callable[[str], None] = lambda reason: None

        # usage ---------------------------------------------------------------------------------------
        self.tracker = UsageTracker(store.load_tracker())
        self.state = "unmanaged"
        self.decision = Decision("unmanaged", False, None, 0, 0)
        self._last_tick = mono()
        self._last_persist = mono()
        self._last_lock_attempt = -1e9
        self._announced = False
        self._lock_failures = 0
        self.session: Optional[SessionInfo] = None
        self.managed_session = False
        self.active = False

        # offline -------------------------------------------------------------------------------------------
        lc = store.kv_get("last_contact")
        self.last_contact: Optional[float] = float(lc) if lc else None
        self.offline_expired = False
        self.sync_ok = True

        # tray ---------------------------------------------------------------------------------------------------
        self.tray_last_seen: Optional[float] = None
        self._session_active_since: Optional[float] = None
        self._tray_launch_failures = 0
        self._last_tray_launch = -1e9
        self._tray_missing_reported = False
        self.stop_requested: Optional[str] = None
        self.uninstall_requested = False
        self._notifs: Deque[Dict[str, Any]] = deque(maxlen=30)
        self._notif_seq = 0
        self.recent_blocks: Deque[Dict[str, str]] = deque(maxlen=20)

        # dedup / rate limits ---------------------------------------------------------------------------------
        self._domain_seen: Dict[str, float] = {}
        self._block_seen: Dict[str, float] = {}
        self._notice_budget: Deque[float] = deque(maxlen=5)
        self._last_request: Dict[str, float] = {}
        self._events_enabled = True

        self.events = EventFactory(self.device_id, self.child_id, self.clock.now, lambda: self.policy.version if self.policy else 0)
        self.apps = None                 # set by runtime (AppController)

    # =====================================================================================================
    # start / stop
    # =====================================================================================================
    def start(self) -> None:
        clean = self.store.kv_get("clean_shutdown") == "1"
        first_run = self.store.kv_get("ever_started") is None
        self.store.kv_set("clean_shutdown", "0")
        self.store.kv_set("ever_started", "1")
        self._load_policy()
        self.emit("agent_state", "start")
        if not first_run and not clean:
            self.emit("tamper", "service_killed")
        if not self.unmanaged_reason:
            self.notify(M.STARTUP_TITLE, M.STARTUP_TEXT, level="info", modal=False)      # NT1: tell the child, always
        self.persist(force=True)

    def stop(self, reason: str = "stop") -> None:
        with self._lock:
            self.emit("agent_state", "stop")
            self.persist(force=True)
            self.store.kv_set("clean_shutdown", "1")

    # =====================================================================================================
    # events / notifications
    # =====================================================================================================
    def emit(self, type_: str, subject: str = "", duration_sec: int = 0) -> None:
        if not self._events_enabled or self.unmanaged_reason or self.offline_expired and type_ not in ("agent_state", "tamper"):
            return
        try:
            self.events.device_id, self.events.child_id = self.device_id, self.child_id
            self.store.add_event(self.events.make(type_, subject, duration_sec))
        except EventError as e:
            log.error("dropped invalid event %s/%r: %s", type_, subject, e)

    def notify(self, title: str, text: str, level: str = "info", modal: bool = True) -> None:
        """Queue a notification for the tray; also show it from the service (WTSSendMessage) when it is important
        and the tray is not alive, so the child never gets a silent failure."""
        self._notif_seq += 1
        self._notifs.append({"id": self._notif_seq, "ts": iso_utc(self.clock.now()), "level": level, "title": title, "text": text})
        if modal and not self.tray_alive() and self.session and self.session.active:
            try:
                self.platform.notify(self.session.session_id, title, text)
            except Exception:
                log.exception("platform notify failed")

    def ack_notifications(self, ids: List[int]) -> None:
        with self._lock:
            keep = [n for n in self._notifs if n["id"] not in set(ids)]
            self._notifs.clear()
            self._notifs.extend(keep)

    def tray_alive(self) -> bool:
        return self.tray_last_seen is not None and self._mono() - self.tray_last_seen < 15

    def tray_seen(self, user: str = "") -> None:
        """The tray reports in.  Only a tray running in the MANAGED user's session counts (a tray in the parent's session
        must not hide the fact that the child's tray was killed)."""
        if user and self.session and user.split("\\")[-1].lower() != self.session.username.split("\\")[-1].lower():
            return
        self.tray_last_seen = self._mono()
        self._tray_launch_failures = 0
        self._tray_missing_reported = False

    # =====================================================================================================
    # policy
    # =====================================================================================================
    def _load_policy(self) -> None:
        raw = self.store.get_json("policy")
        key_b64 = self.store.get_secret("policy_key") if self.cfg.mode == "server" else None
        if key_b64:
            import base64
            self.policy_key = base64.b64decode(key_b64)
        if self.cfg.mode == "local":
            p = self.cfg.path / "policy.json"
            if p.exists():
                try:
                    self._set_policy(parse_policy(json.loads(p.read_text(encoding="utf-8"))))
                except (PolicyError, ValueError) as e:
                    log.error("policy.json invalid: %s", e)
            if self.policy is None:
                self._set_policy(parse_policy(default_local_policy()))
            return
        if raw and self.policy_key:
            try:
                self._set_policy(load_verified(raw, self.policy_key, self.child_id if self.child_id != "local" else None))
            except (PolicyError, PolicySignatureError) as e:       # the stored copy was modified on disk: refuse it
                log.error("stored policy rejected: %s", e)
                self.emit("tamper", "policy_rejected")

    def _set_policy(self, pol: Optional[Policy]) -> None:
        self.policy = pol
        if self.blocklist is not None:
            self.blocklist.apply_policy(pol)
        for cb in self.on_policy_applied:
            try:
                cb(pol)
            except Exception:
                log.exception("policy callback failed")

    def accept_policy(self, raw: Dict[str, Any]) -> bool:
        """A policy arrived from the network: verify HMAC + schema + child + version.  On any failure the previous good
        policy stays in force (tamper test) and a tamper event is queued."""
        with self._lock:
            if self.policy_key is None:
                return False
            try:
                pol = load_verified(raw, self.policy_key, self.child_id, self.policy.version if self.policy else 0)
            except (PolicyError, PolicySignatureError) as e:
                log.warning("received policy rejected: %s", e)
                self.emit("tamper", "policy_rejected")
                return False
            self.store.set_json("policy", raw)
            changed = self.policy is None or pol.version != self.policy.version
            self._set_policy(pol)
            if changed:
                self.persist(force=True)
            return True

    def enroll_result(self, resp: Dict[str, Any]) -> None:
        """Store the result of POST /enroll (called by the enroll CLI / sync client)."""
        import base64
        with self._lock:
            self.device_id, self.child_id = resp["device_id"], resp["child_id"]
            self.child_name = resp.get("child_name", "")
            self.store.set_json("identity", {"device_id": self.device_id, "child_id": self.child_id, "child_name": self.child_name})
            self.store.set_secret("policy_key", base64.b64encode(base64.b64decode(resp["policy_key"])).decode())
            self.store.set_secret("refresh_token", resp["refresh_token"])
            self.store.set_secret("access_token", resp["access_token"])
            self.policy_key = base64.b64decode(resp["policy_key"])
            self.store.kv_del("unenrolled")
            self.unmanaged_reason = ""
            self.note_contact()
            self.accept_policy(resp["policy"])

    # =====================================================================================================
    # contact / offline expiry / clock
    # =====================================================================================================
    def note_contact(self) -> None:
        with self._lock:
            self.last_contact = self.clock.now()
            self.store.kv_set("last_contact", repr(self.last_contact))
            self.sync_ok = True
            if self.offline_expired:
                self.offline_expired = False
                self.emit("agent_state", "offline_recovered")
                self.notify("OpenGuard Kids", "The connection to your parent's server is back. The rules are active again.", "info")

    def sync_failed(self) -> None:
        self.sync_ok = False

    def server_time(self, server_epoch: float, rtt: float) -> None:
        rec = self.clock.sync_server(server_epoch, rtt)
        if rec:
            self.emit("tamper", rec.kind, rec.magnitude)

    def _check_offline_expiry(self, now: float) -> None:
        if self.cfg.mode != "server" or self.unmanaged_reason or self.last_contact is None or self.policy is None:
            return
        limit = self.policy.offline_expiry_days * 86400
        expired = now - self.last_contact > limit
        if expired and not self.offline_expired:
            self.offline_expired = True
            self.emit("agent_state", "offline_expired")          # queued; recording stops after this one event
            self.notify("OpenGuard Kids", M.EXPIRED_TEXT, "info")
        # recovery is handled in note_contact()

    # =====================================================================================================
    # users
    # =====================================================================================================
    def is_managed_user(self, username: str) -> bool:
        u = (username or "").split("\\")[-1].lower()
        if not u:
            return False
        if self.cfg.managed_users:
            return u in {x.lower() for x in self.cfg.managed_users}
        return u not in ("system", "local service", "network service", "root")     # default: every interactive non-system user

    # =====================================================================================================
    # the tick
    # =====================================================================================================
    def tick(self) -> Decision:
        with self._lock:
            mono = self._mono()
            delta, self._last_tick = mono - self._last_tick, mono
            rec = self.clock.observe()
            if rec:
                self.emit("tamper", rec.kind, rec.magnitude)
            now = self.clock.now()
            self._check_offline_expiry(now)
            self._prune(mono)

            session = self.platform.active_session()
            self.session = session
            self.managed_session = bool(session and self.is_managed_user(session.username))
            interactive = bool(session and session.active and not session.locked)
            self.active = self.managed_session and interactive and session.idle_seconds <= IDLE_LIMIT_SECONDS
            self._session_active_since = (self._session_active_since or mono) if (self.managed_session and interactive) else None
            counted = delta if 0 < delta <= MAX_TICK_DELTA else 0.0        # sleep/hibernate gaps are never counted

            pol = self.policy
            if pol is None or self.unmanaged_reason or self.offline_expired or not self.managed_session:
                decision = Decision("unmanaged", False, None, 0, 0)
            else:
                local = self.clock.now_dt(pol.tz())
                pre = self.tracker.evaluate(pol, local, now, active=False)
                if self.active and pre.state == "ok" and counted:
                    self.tracker.add_usage(counted)
                    if self.apps is not None:
                        for g in self.apps.group_active():
                            self.tracker.add_group_usage(g, counted)
                decision = self.tracker.evaluate(pol, local, now, self.active)
                for kind, minutes in decision.warnings:
                    subject = str(minutes) if kind == "quota" else f"schedule:{minutes}"
                    self.emit("quota_warning", subject)
                    self.notify("OpenGuard Kids", M.warning_text(kind, minutes), "warning", modal=False)
            self._transition(decision, pol, now)
            self.decision = decision

            if decision.lock and self.managed_session and interactive:
                self._lock_now(decision, pol, mono)
            else:
                self._announced = False

            poll_due = self.apps is not None and self.managed_session and mono - getattr(self, "_last_app_poll", 0) >= 2.0
            if poll_due:
                self._last_app_poll = mono
            self._tray_watchdog(mono)
            self.persist()
        if poll_due:        
            try:
                self.apps.poll()
            except Exception:
                log.exception("app poll failed")
        return decision

    def _transition(self, d: Decision, pol: Optional[Policy], now: float) -> None:
        if d.state == self.state:
            return
        old, self.state = self.state, d.state
        if d.state.startswith("locked_"):
            self.emit("locked", {"locked_quota": "quota", "locked_schedule": "schedule", "locked_parent": "parent"}[d.state])
        log.info("state %s -> %s", old, d.state)

    def _lock_now(self, d: Decision, pol: Optional[Policy], mono: float) -> None:
        if mono - self._last_lock_attempt < RELOCK_MIN_INTERVAL:
            return
        self._last_lock_attempt = mono
        if not self._announced:
            self._announced = True
            text = self.reason_text()
            self.notify("OpenGuard Kids - screen time", text, "block")
        sid = self.session.session_id if self.session else 0
        ok = False
        try:
            ok = self.platform.lock_session(sid)
        except Exception:
            log.exception("lock failed")
        self._lock_failures = 0 if ok else self._lock_failures + 1

    def _prune(self, mono: float) -> None:
        if len(self._domain_seen) > 2000:
            self._domain_seen = {k: v for k, v in self._domain_seen.items() if mono - v < DOMAIN_LOG_DEDUP_SECONDS}
        if len(self._block_seen) > 500:
            self._block_seen = {k: v for k, v in self._block_seen.items() if mono - v < 60}

    # =====================================================================================================
    # tray supervision (no hidden mode, but also: killing the tray does not free the child)
    # =====================================================================================================
    def _tray_watchdog(self, mono: float) -> None:
        if not self.cfg.tray_required or not self.managed_session or self.unmanaged_reason or self.offline_expired:
            return
        since = self._session_active_since
        if since is None or mono - since < 45:                       # give the tray time to start after login
            return
        if self.tray_alive():
            return
        if not self._tray_missing_reported:
            self._tray_missing_reported = True
            self.emit("tamper", "tray_missing")
        if mono - self._last_tray_launch < 30:
            return
        self._last_tray_launch = mono
        sid = self.session.session_id if self.session else 0
        ok = self.platform.launch_tray(sid, getattr(self.cfg, "tray_command", None) or [])
        if ok:
            self._tray_launch_failures = 0
        else:
            self._tray_launch_failures += 1
            if self._tray_launch_failures >= 5:                      # we cannot show the child that we are running -> stop
                log.error("the tray cannot be displayed: self-stop (no hidden mode)")
                self.emit("agent_state", "stop")
                self.stop_requested = "tray_cannot_display"

    # =====================================================================================================
    # DNS / app callbacks (wired by the runtime)
    # =====================================================================================================
    def dns_enforcing(self) -> bool:
        return (self.policy is not None and not self.unmanaged_reason and not self.offline_expired
                and self.managed_session and not self.tracker.is_paused(self.clock.now()))

    def app_enforcing(self) -> bool:
        return self.dns_enforcing()

    def safesearch_on(self) -> bool:
        return bool(self.policy and self.policy.safesearch)

    def block_doh_on(self) -> bool:
        return bool(self.policy and self.policy.block_doh)

    def on_domain_query(self, name: str) -> None:
        if not self.cfg.log_domain_queries:
            return
        mono = self._mono()
        if mono - self._domain_seen.get(name, -1e9) < DOMAIN_LOG_DEDUP_SECONDS:
            return
        self._domain_seen[name] = mono
        self.emit("domain_query", name)

    def on_domain_blocked(self, name: str, decision) -> None:
        mono = self._mono()
        if mono - self._block_seen.get(name, -1e9) < 10:          # A, AAAA and HTTPS queries arrive together
            return
        self._block_seen[name] = mono
        reason = self.blocklist.explain(decision, self.policy.set_by if self.policy else "") if self.blocklist else "Blocked."
        self.emit("blocked_domain", name)
        self.recent_blocks.appendleft({"ts": iso_utc(self.clock.now()), "what": name, "kind": "website", "reason": reason})
        # a toast for HTTPS sites (the browser can only show a certificate/connection error there): max 5 per minute
        while self._notice_budget and mono - self._notice_budget[0] > 60:
            self._notice_budget.popleft()
        if len(self._notice_budget) < 5:
            self._notice_budget.append(mono)
            self.notify("Website blocked", f"{name}: {reason}", "block", modal=False)

    def explain_host(self, host: str) -> str:
        if self.blocklist is None:
            return "Blocked."
        return self.blocklist.explain(self.blocklist.decide(host), self.policy.set_by if self.policy else "")

    def on_app_event(self, type_: str, subject: str, duration: int) -> None:
        self.emit(type_, subject, duration)

    def on_app_blocked(self, name: str, reason: str, _who: str) -> None:
        who = f" {self.policy.set_by} set this rule." if self.policy and self.policy.set_by else ""
        text = f"\"{name}\" was closed: {reason}{who}"
        self.recent_blocks.appendleft({"ts": iso_utc(self.clock.now()), "what": name, "kind": "app", "reason": text})
        self.notify("App closed", text, "block")

    def budget_left(self, group: str) -> Optional[int]:
        return self.tracker.group_remaining(self.policy, group) if self.policy else None

    # =====================================================================================================
    # child requests (from the tray / block page)
    # =====================================================================================================
    def request_more_time(self, minutes: int = 15) -> Tuple[bool, str]:
        with self._lock:
            mono = self._mono()
            if mono - self._last_request.get("more_time", -1e9) < 300:
                return False, "You already asked a moment ago. Please wait a few minutes for your parent to answer."
            self._last_request["more_time"] = mono
            minutes = max(5, min(int(minutes), 120))
            self.emit("unlock_request", "more_time", minutes * 60)
        self.wake_sync()
        return True, "I asked your parent for more time. You will see the answer here."

    def request_unblock(self, domain: str) -> Tuple[bool, str]:
        with self._lock:
            d = clean_subject(domain)[:100]
            if not d or d == "this website":
                return False, "I could not tell which page you mean."
            mono = self._mono()
            if mono - self._last_request.get("d:" + d, -1e9) < 300:
                return False, "You already told your parent about this page."
            self._last_request["d:" + d] = mono
            self.emit("unlock_request", "domain:" + d)
        self.wake_sync()
        return True, "I told your parent you think this page was blocked by mistake."

    # =====================================================================================================
    # commands from the parent (WebSocket / heartbeat)
    # =====================================================================================================
    def handle_command(self, cmd: Dict[str, Any]) -> Tuple[bool, str]:
        """Verify and apply one command.  Returns (applied, reason).  Never raises."""
        with self._lock:
            try:
                return self._handle_command(cmd)
            except Exception as e:
                log.exception("command failed")
                return False, f"error: {e}"

    def _handle_command(self, cmd: Dict[str, Any]) -> Tuple[bool, str]:
        if self.policy_key is None:
            return False, "no key"
        signed = {k: cmd.get(k) for k in ("id", "device_id", "cmd", "minutes", "until", "issued_at", "expires_at", "sig")}
        if not verify_signature(signed, self.policy_key, "sig"):
            self.emit("tamper", "policy_rejected")
            return False, "bad signature"
        if signed["device_id"] != self.device_id:
            return False, "wrong device"
        if signed["cmd"] not in COMMAND_TYPES:
            return False, "unknown command"
        try:
            exp = datetime.strptime(signed["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except (TypeError, ValueError):
            return False, "bad expiry"
        now = self.clock.now()
        if now > exp:
            return False, "expired"
        cid = str(signed["id"])
        if self.store.command_seen(cid):
            return True, "duplicate"                              # already applied: ack again, do not re-apply
        minutes = signed.get("minutes")
        pol = self.policy
        local = self.clock.now_dt(pol.tz()) if pol else self.clock.now_dt()
        slot_ok = sched.is_allowed(pol.schedule, local) if pol else True
        c = signed["cmd"]
        if c == "lock":
            self.tracker.parent_lock = True
        elif c == "unlock":
            self.tracker.parent_lock = False
            self.emit("override_granted", "unlock")
        elif c == "add_minutes":
            m = int(minutes or 0)
            if not 1 <= m <= 240:
                return False, "bad minutes"
            self.tracker.add_minutes(m, slot_ok)
            self.emit("override_granted", f"add_minutes:{m}", m * 60)
            self.notify("OpenGuard Kids", f"Your parent gave you {m} more minutes.", "info", modal=False)
        elif c == "pause":
            m = int(minutes or 0)
            if not 1 <= m <= 240:
                return False, "bad minutes"
            self.tracker.pause(now, m)
            self.emit("override_granted", f"pause:{m}", m * 60)
            self.notify("OpenGuard Kids", f"Your parent paused the rules for {m} minutes.", "info", modal=False)
        elif c == "resume":
            self.tracker.resume()
            self.emit("override_granted", "resume")
        elif c == "policy_changed":
            self.request_policy_fetch()
        elif c == "wipe_cache":
            self.store.wipe_cache()
            self.tracker = UsageTracker()
        elif c == "revoke":
            self.unenroll("revoked")
        self.store.mark_command(cid, now)
        self.persist(force=True)
        return True, "applied"

    # =====================================================================================================
    # unenroll / uninstall
    # =====================================================================================================
    def unenroll(self, reason: str) -> None:
        """Device removed by the parent (403 device_revoked / revoke command): stop managing, tell the child, restore DNS."""
        with self._lock:
            if self.unmanaged_reason:
                return
            log.warning("unenrolled: %s", reason)
            try:
                self.on_unenroll(reason)
            except Exception:
                log.exception("unenroll hook failed")
            self.store.wipe_everything()
            self.store.kv_set("unenrolled", reason)
            self.store.kv_set("ever_started", "1")
            self.unmanaged_reason = reason
            self.policy, self.policy_key = None, None
            self.tracker = UsageTracker()
            if self.blocklist is not None:
                self.blocklist.apply_policy(None)
            self.device_id = self.child_id = "local"
            self.notify("OpenGuard Kids", M.UNENROLLED_TEXT, "info")

    def authorize_uninstall_done(self) -> None:
        self.emit("agent_state", "uninstall")
        self.uninstall_requested = True

    # =====================================================================================================
    # persistence and state for the tray / heartbeat
    # =====================================================================================================
    def persist(self, force: bool = False) -> None:
        mono = self._mono()
        if not force and mono - self._last_persist < 5:
            return
        self._last_persist = mono
        try:
            self.store.save_tracker(self.tracker.to_state())
            self.store.kv_set("clock_last", repr(self.clock.snapshot()))
        except Exception:
            log.exception("persist failed")

    def reason_text(self) -> str:
        d, pol = self.decision, self.policy
        nxt = ""
        if d.next_allowed_local is not None and pol is not None:
            nxt = M.next_allowed_text(d.next_allowed_local, self.clock.now_dt(pol.tz()))
        return M.lock_reason(d.state, pol.set_by if pol else "", nxt)

    def heartbeat_body(self) -> Dict[str, Any]:
        d = self.decision
        state = "offline_expired" if self.offline_expired else d.state
        return {"agent_version": self.version, "policy_version": self.policy.version if self.policy else 0, "state": state,
                "used_seconds_today": int(self.tracker.used), "remaining_seconds": d.remaining_seconds,
                "agent_time": iso_utc(self.clock.now()), "clock_suspect": bool(self.clock.suspect)}

    def public_state(self) -> Dict[str, Any]:
        d, pol = self.decision, self.policy
        paused_min = max(0, int((self.tracker.paused_until - self.clock.now()) // 60)) if self.tracker.paused_until else 0
        offline_days = 0
        if self.last_contact:
            offline_days = int((self.clock.now() - self.last_contact) // 86400)
        return {
            "version": self.version, "mode": self.cfg.mode, "enrolled": self.cfg.mode == "local" or bool(self.policy_key),
            "unmanaged_reason": self.unmanaged_reason, "managed_session": self.managed_session,
            "state": "offline_expired" if self.offline_expired else d.state,
            "remaining_seconds": d.remaining_seconds, "used_seconds": int(self.tracker.used), "quota_seconds": d.quota_seconds,
            "limiting": d.limiting, "reason_text": self.reason_text(), "paused_minutes": paused_min,
            "set_by": pol.set_by if pol else "", "policy_version": pol.version if pol else 0, "child_name": self.child_name,
            "offline": not self.sync_ok, "offline_days": offline_days, "offline_expired": self.offline_expired,
            "clock_suspect": bool(self.clock.suspect), "safesearch": bool(pol and pol.safesearch),
            "notifications": list(self._notifs), "recent_blocks": list(self.recent_blocks),
            "rule_changes": self.store.rule_changes(50), "notices": self.store.notices(10),
            "usage_history": self.store.usage_history(7),
            "log_domains": self.cfg.log_domain_queries,
        }

    # =====================================================================================================
    # loop
    # =====================================================================================================
    def run_forever(self, stop_event: threading.Event) -> None:
        while not stop_event.is_set() and not self.stop_requested and not self.uninstall_requested:
            t0 = time.monotonic()
            try:
                self.tick()
            except Exception:
                log.exception("tick failed")
            stop_event.wait(max(0.05, TICK_SECONDS - (time.monotonic() - t0)))
