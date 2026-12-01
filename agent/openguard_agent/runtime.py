"""Assembles and supervises the whole agent: engine + DNS proxy + block page + app control + IPC + sync + watchdog.

Failure philosophy:
* the DNS proxy crashing must never leave the child without internet -> health check, restart, and as a last resort the
  original DNS settings are restored (fail-open for connectivity, never for time rules);
* DNS settings are restored on every exit path (stop, uninstall, revoke, offline expiry, unhandled exception).
"""
from __future__ import annotations

import atexit
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlparse

from . import __version__
from .clock import TrustedClock
from .config import AgentConfig
from .dns.blocklist import Blocklist
from .dns.blockpage import BlockPageServer
from .dns.doh import DohBlocker
from .dns.netconfig import DnsConfigurator
from .dns.proxy import DNSProxy
from .engine import Engine
from .enforcer.app_control import AppController
from .ipc.server import IpcServer
from .secure import SecretBox, load_or_create_key
from .store import Store, acl
from .sync.api import ApiClient
from .sync.client import SyncClient
from .sync.ws import WsClient
from .winplat import Platform, default_platform

log = logging.getLogger("openguard.runtime")


def find_lists_dir(cfg: AgentConfig) -> Path:
    candidates = [cfg.path / "lists", Path(getattr(sys, "_MEIPASS", "")) / "data",
                  Path(__file__).resolve().parents[2] / "data", Path(sys.executable).parent / "data"]
    for c in candidates:
        if (c / "categories.csv").exists():
            return c
    raise FileNotFoundError("categories.csv not found (looked in %s)" % ", ".join(map(str, candidates)))


class AgentRuntime:
    def __init__(self, cfg: AgentConfig, platform: Optional[Platform] = None, service_mode: bool = False) -> None:
        self.cfg = cfg
        self.service_mode = service_mode
        self.platform = platform or default_platform(service_mode)
        self.stop_event = threading.Event()
        self.stop_reason = ""
        self.uninstalled = False
        self._threads: List[threading.Thread] = []
        self._dns_applied = False
        self._proxy_failures = 0
        self._stopped = False

        cfg.path.mkdir(parents=True, exist_ok=True)
        acl.lock_down(cfg.path)
        self.store = Store(cfg.path / "agent.db", SecretBox(load_or_create_key(cfg.path)))
        last = self.store.kv_get("clock_last")
        self.clock = TrustedClock(persisted_last=float(last) if last else None)
        self.engine = Engine(cfg, self.store, self.platform, self.clock)
        self.engine.version = __version__

        lists = find_lists_dir(cfg)
        self.blocklist = Blocklist.from_files(lists)
        self.engine.blocklist = self.blocklist
        self.doh = DohBlocker.from_file(lists / "doh_endpoints.txt")
        if cfg.server_url:
            host = urlparse(cfg.server_url).hostname
            if host:
                self.blocklist.add_exempt(host)            # the parent's server must always be reachable

        self.netconfig = DnsConfigurator(self.store, enabled=cfg.manage_system_dns)
        self._upstream_cache: Tuple[float, List[str]] = (0.0, [])
        self.proxy: Optional[DNSProxy] = None
        self.blockpage: Optional[BlockPageServer] = None
        self.apps = AppController(lambda: self.engine.policy, self.engine.is_managed_user, self.engine.app_enforcing,
                                  self.engine.budget_left, self.engine.on_app_event, self.engine.on_app_blocked)
        self.engine.apps = self.apps
        self.engine.on_unenroll = lambda reason: threading.Thread(target=self._restore_dns, daemon=True).start()   # PowerShell is slow: not under the engine lock
        self.ipc = IpcServer(self.engine, cfg.path, cfg.ipc_port, self._uninstall)

        self.api: Optional[ApiClient] = None
        self.sync: Optional[SyncClient] = None
        self.ws: Optional[WsClient] = None
        if cfg.mode == "server" and cfg.server_url:
            self.api = ApiClient(cfg.server_url, cfg.server_pin, cfg.trust_on_first_use)
            self.sync = SyncClient(self.engine, self.api)
            self.ws = WsClient(self.sync)

    # ------------------------------------------------------------------ dns
    def _upstreams(self) -> List[str]:
        if self.cfg.dns_upstream:
            return self.cfg.dns_upstream
        ts, cached = self._upstream_cache
        if time.monotonic() - ts > 30:
            try:
                cached = self.netconfig.upstream_servers()
            except Exception:
                log.exception("reading upstream resolvers failed")
            self._upstream_cache = (time.monotonic(), cached)
        return cached or ["1.1.1.1", "8.8.8.8"]

    def _make_proxy(self) -> DNSProxy:
        e = self.engine
        return DNSProxy(self.blocklist, self._upstreams, self.doh, e.dns_enforcing, e.safesearch_on, e.block_doh_on,
                        e.on_domain_blocked, e.on_domain_query, self.cfg.dns_listen, self.cfg.dns_port)

    def _start_dns(self) -> None:
        try:
            self.proxy = self._make_proxy()
            self.proxy.start()
            log.info("DNS proxy listening on %s:%s", self.cfg.dns_listen, self.proxy.port)
        except OSError as e:
            log.error("DNS proxy could not start (%s). Port 53 may be used by another service; DNS filtering is OFF and system DNS is untouched.", e)
            self.proxy = None
        try:
            self.blockpage = BlockPageServer(self.engine.explain_host, self.engine.request_unblock, "127.0.0.1", self.cfg.blockpage_port)
            self.blockpage.start()
        except OSError as e:
            log.warning("block page could not start on port %s: %s", self.cfg.blockpage_port, e)
            self.blockpage = None

    def _restore_dns(self) -> None:
        try:
            self.netconfig.restore()
        except Exception:
            log.exception("restoring DNS failed")
        self._dns_applied = False

    def _want_dns(self) -> bool:
        e = self.engine
        return bool(self.cfg.manage_system_dns and self.proxy is not None and e.policy is not None
                    and not e.unmanaged_reason and not e.offline_expired)

    # ------------------------------------------------------------------ uninstall (parent password on the child's PC)
    def _uninstall(self, email: str, password: str, totp: Optional[str]) -> Tuple[bool, str]:
        if not self.sync:
            return False, "This computer works without a server. Ask an administrator to remove it."
        ok, msg = self.sync.uninstall_authorize(email, password, totp)
        if ok:
            self.engine.authorize_uninstall_done()
            self.uninstalled = True
            self.request_stop("uninstall")
            return True, "OpenGuard Kids will now remove its rules and stop."
        return False, msg

    def request_stop(self, reason: str) -> None:
        self.stop_reason = self.stop_reason or reason
        self.stop_event.set()

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        atexit.register(self._restore_on_exit)
        self.engine.start()
        self._start_dns()
        self.ipc.start()
        self._spawn(self._engine_loop, "engine")
        self._spawn(self._watchdog, "watchdog")
        if self.sync:
            self._spawn(lambda: self.sync.run(self.stop_event), "sync")
            self._spawn(lambda: self.ws.run(self.stop_event), "ws")
        log.info("OpenGuard Kids %s started (mode=%s)", __version__, self.cfg.mode)

    def _spawn(self, fn, name: str) -> None:
        t = threading.Thread(target=fn, name=name, daemon=True)
        t.start()
        self._threads.append(t)

    def _engine_loop(self) -> None:
        self.engine.run_forever(self.stop_event)
        if self.engine.stop_requested:
            self.request_stop(self.engine.stop_requested)
        elif self.engine.uninstall_requested:
            self.request_stop("uninstall")

    def _watchdog(self) -> None:
        last_verify = last_health = 0.0
        while not self.stop_event.wait(5):
            now = time.monotonic()
            try:
                want = self._want_dns()
                if want and not self._dns_applied and self.proxy is not None:
                    self.netconfig.apply()
                    self._dns_applied = True
                elif not want and self._dns_applied:
                    self._restore_dns()                                   # unmanaged / offline-expired / proxy gone: fail-open for DNS
                if self._dns_applied and now - last_verify > 30:
                    last_verify = now
                    bad = self.netconfig.verify()
                    if bad:
                        log.warning("DNS settings were changed on %d adapter(s); re-applied", len(bad))
                        self.engine.emit("tamper", "dns_changed", len(bad))
                if self.proxy is not None and now - last_health > 10:
                    last_health = now
                    if self.proxy.healthy():
                        self._proxy_failures = 0
                    else:
                        self._proxy_failures += 1
                        if self._proxy_failures >= 3:
                            self._recover_proxy()
                elif self.proxy is None and self.cfg.dns_port and now - last_health > 30:
                    last_health = now
                    self._try_start_proxy_again()
            except Exception:
                log.exception("watchdog error")

    def _recover_proxy(self) -> None:
        log.error("DNS proxy unhealthy: restarting")
        try:
            self.proxy.stop()
            self.proxy = self._make_proxy()
            self.proxy.start()
            self._proxy_failures = 0
        except OSError:
            log.error("DNS proxy could not be restarted: restoring the original DNS settings so the internet keeps working")
            self.proxy = None
            self._restore_dns()

    def _try_start_proxy_again(self) -> None:
        try:
            self.proxy = self._make_proxy()
            self.proxy.start()
            self._proxy_failures = 0
        except OSError:
            self.proxy = None

    def _restore_on_exit(self) -> None:
        if not self._stopped:
            self._restore_dns()

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self.stop_event.set()
        log.info("stopping (%s)", self.stop_reason or "requested")
        try:
            if self.sync and not self.engine.unmanaged_reason:
                self.sync.upload_events(max_batches=3)                    # best effort flush
        except Exception:
            pass
        try:
            self.engine.stop(self.stop_reason)
        except Exception:
            log.exception("engine stop failed")
        self._restore_dns()
        for part in (self.proxy, self.blockpage, self.ipc):
            try:
                if part:
                    part.stop()
            except Exception:
                log.exception("stopping a component failed")
        self.store.close()

    def run_forever(self) -> str:
        self.start()
        try:
            while not self.stop_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            self.stop_reason = "keyboard"
        finally:
            self.stop()
        return self.stop_reason
