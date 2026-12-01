"""Application control by SHA-256 (+ file name as a secondary match).

* Poll processes with psutil; hash each *new* executable once (cache by path + mtime + size - never hash every second).
* Block rule matches by hash OR exe name -> terminate, tell the child which app / why / who set the rule.
  Renaming notepad.exe to game.exe does not help: the hash still matches.
* Allow rule without group  -> explicit exemption.      Allow rule WITH group -> allowed while the group's daily budget lasts.
* Only processes of managed users are touched; critical Windows processes and the agent itself are never killed.
* Telemetry: app_start / app_stop for user applications (dedup per executable; system folders and background helpers ignored).
"""
from __future__ import annotations

import hashlib
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from ..policy import AppRule, Policy

log = logging.getLogger("openguard.apps")
IS_WINDOWS = sys.platform.startswith("win")

PROTECTED_NAMES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "explorer.exe", "dwm.exe", "fontdrvhost.exe", "logonui.exe", "taskmgr.exe", "sihost.exe", "ctfmon.exe", "conhost.exe",
    "python.exe", "pythonw.exe", "openguard-service.exe", "openguard-tray.exe",
    "init", "systemd", "bash", "sh", "login", "sshd",
}
IGNORED_TELEMETRY = {
    "onedrive.exe", "msedgewebview2.exe", "searchhost.exe", "startmenuexperiencehost.exe", "runtimebroker.exe",
    "textinputhost.exe", "shellexperiencehost.exe", "applicationframehost.exe", "backgroundtaskhost.exe",
    "securityhealthsystray.exe", "widgets.exe", "phoneexperiencehost.exe", "systemsettings.exe", "smartscreen.exe",
}


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


class HashCache:
    def __init__(self, hasher: Callable[[str], str] = sha256_file) -> None:
        self._hasher = hasher
        self._c: Dict[Tuple[str, int, int], str] = {}
        self.computed = 0

    def get(self, path: str) -> Optional[str]:
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (path, st.st_mtime_ns, st.st_size)
        h = self._c.get(key)
        if h is None:
            try:
                h = self._hasher(path)
            except OSError:
                return None
            self._c[key] = h
            self.computed += 1
            if len(self._c) > 5000:
                self._c.clear()
        return h


@dataclass
class Verdict:
    action: str                # allow | block
    rule: Optional[AppRule] = None
    reason: str = ""           # machine key: rule | budget
    group: Optional[str] = None
    budgeted: bool = False     # allowed but counted against a group budget


def match_rules(policy: Policy, exe_path: str, sha: Optional[str], budget_left: Callable[[str], Optional[int]]) -> Verdict:
    """Evaluation order from docs/protocol.md (apps): allow (hash/name) -> block (hash/name) -> group budget."""
    name = os.path.basename(exe_path).lower()
    matched: List[AppRule] = [r for r in policy.app_rules if (sha and sha in r.sha256) or name in r.exe_names]
    allows = [r for r in matched if r.action == "allow"]
    blocks = [r for r in matched if r.action == "block"]
    for r in allows:
        if r.group:
            left = budget_left(r.group)
            if left is not None and left <= 0:
                return Verdict("block", r, "budget", r.group)
            return Verdict("allow", r, "rule", r.group, budgeted=left is not None)
    if allows:
        return Verdict("allow", allows[0], "rule")
    if blocks:
        r = blocks[0]
        return Verdict("block", r, "rule", r.group)
    return Verdict("allow")


@dataclass
class _Running:
    name: str
    start_mono: float
    pids: Set[int] = field(default_factory=set)
    group: Optional[str] = None


class AppController:
    def __init__(self,
                 get_policy: Callable[[], Optional[Policy]],
                 is_managed_user: Callable[[str], bool],
                 enforcing: Callable[[], bool],
                 budget_left: Callable[[str], Optional[int]],
                 on_event: Callable[[str, str, int], None],
                 on_block: Callable[[str, str, str], None],
                 process_iter: Optional[Callable[[], Iterable]] = None,
                 mono: Callable[[], float] = time.monotonic,
                 hash_cache: Optional[HashCache] = None,
                 protected_dirs: Iterable[str] = ()) -> None:
        self.get_policy, self.is_managed_user, self.enforcing, self.budget_left = get_policy, is_managed_user, enforcing, budget_left
        self.on_event, self.on_block = on_event, on_block
        self._iter = process_iter or self._default_iter
        self._mono = mono
        self.hashes = hash_cache or HashCache()
        self._decided: Dict[Tuple[int, float], Verdict] = {}     # (pid, create_time) -> verdict
        self._running: Dict[str, _Running] = {}                  # exe path -> run info
        self._last_blocked_notice: Dict[str, float] = {}
        self._kill_pending: Dict[int, float] = {}
        self._own_pid = os.getpid()
        self._protected_dirs = [d.lower() for d in protected_dirs]
        if IS_WINDOWS:
            root = os.environ.get("SystemRoot", r"C:\Windows").lower()
            self._protected_dirs.append(root)
        self._last_poll = mono()

    @staticmethod
    def _default_iter():
        import psutil
        return psutil.process_iter(["pid", "name", "exe", "username", "create_time"])

    def _is_protected(self, name: str, exe: str, pid: int) -> bool:
        if pid <= 4 or pid == self._own_pid:
            return True
        if name.lower() in PROTECTED_NAMES:
            return True
        low = exe.lower()
        return any(low.startswith(d) for d in self._protected_dirs)

    def group_active(self) -> Set[str]:
        """Budget groups with at least one running (allowed) process - the engine adds elapsed active time to them."""
        return {r.group for r in self._running.values() if r.group}

    # -----------------------------------------------------------------------------------------------------
    def poll(self) -> Dict[str, int]:
        """One scan.  Returns {} (kept for symmetry); side effects are events / kills / notifications."""
        now = self._mono()
        policy = self.get_policy()
        active = self.enforcing() and policy is not None
        alive_keys: Set[Tuple[int, float]] = set()
        paths_now: Dict[str, Set[int]] = {}
        for proc in self._iter():
            try:
                info = proc.info
                pid, exe, user = info["pid"], info.get("exe") or "", info.get("username") or ""
                name = info.get("name") or os.path.basename(exe)
                if not exe or not self.is_managed_user(user):
                    continue
                key = (pid, float(info.get("create_time") or 0))
                alive_keys.add(key)
                protected = self._is_protected(name, exe, pid)
                verdict = self._decided.get(key)
                if verdict is None:
                    verdict = Verdict("allow")
                    if active and not protected:
                        sha = self.hashes.get(exe)
                        verdict = match_rules(policy, exe, sha, self.budget_left)
                    self._decided[key] = verdict
                elif active and not protected and verdict.budgeted and verdict.group:
                    left = self.budget_left(verdict.group)            # budget may run out while the app is running
                    if left is not None and left <= 0:
                        verdict = Verdict("block", verdict.rule, "budget", verdict.group)
                        self._decided[key] = verdict
                if verdict.action == "block" and active and not protected:
                    self._block(proc, pid, exe, verdict, now)
                    continue
                if not protected and not self._is_telemetry_ignored(name, exe):
                    paths_now.setdefault(exe, set()).add(pid)
                    run = self._running.get(exe)
                    if run is None:
                        label = (verdict.rule.name if verdict.rule else Path(exe).stem)[:80]
                        run = self._running[exe] = _Running(label, now, set(), verdict.group if verdict.budgeted else None)
                        self.on_event("app_start", label, 0)
                    run.pids.add(pid)
            except Exception as e:                                      # process vanished / access denied
                if type(e).__name__ not in ("NoSuchProcess", "AccessDenied", "ZombieProcess"):
                    log.debug("poll error: %r", e)
        # stopped applications
        for exe in list(self._running):
            if exe not in paths_now:
                run = self._running.pop(exe)
                self.on_event("app_stop", run.name, int(now - run.start_mono))
        for k in [k for k in self._decided if k not in alive_keys]:
            del self._decided[k]
        for pid in [p for p in self._kill_pending if not any(k[0] == p for k in alive_keys)]:
            del self._kill_pending[pid]
        self._last_poll = now
        return {}

    def _is_telemetry_ignored(self, name: str, exe: str) -> bool:
        return name.lower() in IGNORED_TELEMETRY

    def _block(self, proc, pid: int, exe: str, verdict: Verdict, now: float) -> None:
        name = verdict.rule.name if verdict.rule else Path(exe).stem
        try:
            if pid in self._kill_pending and now - self._kill_pending[pid] > 2.0:
                proc.kill()                                             # terminate() was ignored: force it
            elif pid not in self._kill_pending:
                proc.terminate()
                self._kill_pending[pid] = now
        except Exception as e:
            log.warning("could not stop %s: %r", name, e)
        last = self._last_blocked_notice.get(name, -1e9)
        if now - last > 30:                                             # one event + one window per app per 30 s
            self._last_blocked_notice[name] = now
            if verdict.reason == "budget":
                reason = f"Your daily time for \"{verdict.group}\" apps is used up."
            else:
                reason = (verdict.rule.reason if verdict.rule and verdict.rule.reason else "this app is not allowed right now")
            self.on_event("blocked_app", name, 0)
            self.on_block(name, reason, "")

    def stop_all_blocked_now(self) -> None:
        self._decided.clear()
