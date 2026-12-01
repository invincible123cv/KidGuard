"""Platform abstraction.

A Windows *service* runs in session 0 and cannot show UI, read the child's idle time with GetLastInputInfo, or call
LockWorkStation for the child's session.  Everything session-specific is therefore done with the WTS APIs, which work
from session 0 (via ctypes - no pywin32 needed for this part):

* session / user / state      WTSQuerySessionInformationW (WTSUserName, WTSConnectState)
* idle time (authoritative!)  WTSINFOW.LastInputTime vs CurrentTime   (the tray is NOT trusted for this: a child could
                              make a script claim "idle" forever; the service reads it itself)
* lock                        WTSDisconnectSession  (back to the sign-in screen = same effect as Win+L; the service has
                              no LockWorkStation) - ``LockWorkStation`` is used when running as a plain script (dev mode)
* message box in the session  WTSSendMessageW       (shows "app blocked / time is up" even if the tray is dead)
* locked state                SERVICE_CONTROL_SESSIONCHANGE events (set_locked) + LogonUI.exe probe to reconcile
"""
from __future__ import annotations

import ctypes
import getpass
import logging
import os
import sys
import threading
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

log = logging.getLogger("openguard.platform")
IS_WINDOWS = sys.platform.startswith("win")


@dataclass
class SessionInfo:
    session_id: int
    username: str
    active: bool            # interactive session in the "active" connect state (not disconnected / at the sign-in screen)
    locked: bool
    idle_seconds: float


class Platform:
    name = "base"
    service_mode = False

    def active_session(self) -> Optional[SessionInfo]:
        raise NotImplementedError

    def lock_session(self, session_id: int) -> bool:
        raise NotImplementedError

    def notify(self, session_id: int, title: str, text: str, timeout: int = 15) -> None:
        raise NotImplementedError

    def set_locked(self, session_id: int, locked: bool) -> None:
        pass

    def launch_tray(self, session_id: int, command: List[str]) -> bool:
        return False


# ---------------------------------------------------------------------------------------------------------------
class FakePlatform(Platform):
    """Controllable platform for tests and for the simulator."""
    name = "fake"

    def __init__(self, username: str = "kid") -> None:
        self.username = username
        self.present = True
        self.active = True
        self.locked = False
        self.idle = 0.0
        self.locks: List[int] = []
        self.notifications: List[tuple] = []
        self.tray_launches: List[tuple] = []
        self.lock_works = True
        self.tray_launch_works = True

    def active_session(self) -> Optional[SessionInfo]:
        if not self.present:
            return None
        return SessionInfo(1, self.username, self.active, self.locked, self.idle)

    def lock_session(self, session_id: int) -> bool:
        self.locks.append(session_id)
        if self.lock_works:
            self.locked = True
        return self.lock_works

    def notify(self, session_id: int, title: str, text: str, timeout: int = 15) -> None:
        self.notifications.append((title, text))

    def launch_tray(self, session_id: int, command: List[str]) -> bool:
        self.tray_launches.append((session_id, tuple(command)))
        return self.tray_launch_works


class ConsolePlatform(FakePlatform):
    """Development on Linux/macOS: the current user, never idle, 'locking' just logs."""
    name = "console"

    def __init__(self) -> None:
        super().__init__(getpass.getuser())

    def lock_session(self, session_id: int) -> bool:
        log.warning("[dev] would LOCK the workstation now")
        self.locks.append(session_id)
        return True

    def notify(self, session_id: int, title: str, text: str, timeout: int = 15) -> None:
        log.warning("[dev] notification: %s - %s", title, text)
        self.notifications.append((title, text))


# ---------------------------------------------------------------------------------------------------------------
if IS_WINDOWS:
    from ctypes import wintypes

    _wts = ctypes.windll.wtsapi32
    _k32 = ctypes.windll.kernel32
    _u32 = ctypes.windll.user32
    WTSUserName, WTSConnectState, WTSSessionInfo = 5, 8, 24
    WTSActive = 0

    class WTSINFOW(ctypes.Structure):
        _fields_ = [
            ("State", ctypes.c_int), ("SessionId", wintypes.DWORD),
            ("IncomingBytes", wintypes.DWORD), ("OutgoingBytes", wintypes.DWORD),
            ("IncomingFrames", wintypes.DWORD), ("OutgoingFrames", wintypes.DWORD),
            ("IncomingCompressedBytes", wintypes.DWORD), ("OutgoingCompressedBytes", wintypes.DWORD),
            ("WinStationName", ctypes.c_wchar * 32), ("Domain", ctypes.c_wchar * 17), ("UserName", ctypes.c_wchar * 21),
            ("ConnectTime", ctypes.c_int64), ("DisconnectTime", ctypes.c_int64), ("LastInputTime", ctypes.c_int64),
            ("LogonTime", ctypes.c_int64), ("CurrentTime", ctypes.c_int64),
        ]

    _k32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
    _wts.WTSQuerySessionInformationW.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
                                                 ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    _wts.WTSQuerySessionInformationW.restype = wintypes.BOOL
    _wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    _wts.WTSDisconnectSession.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL]
    _wts.WTSDisconnectSession.restype = wintypes.BOOL
    _wts.WTSSendMessageW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD, wintypes.LPWSTR,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
    _wts.WTSSendMessageW.restype = wintypes.BOOL
    _k32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]

    def _wts_query(session_id: int, cls: int) -> Optional[ctypes.c_void_p]:
        buf, size = ctypes.c_void_p(), wintypes.DWORD()
        if not _wts.WTSQuerySessionInformationW(None, session_id, cls, ctypes.byref(buf), ctypes.byref(size)):
            return None
        return buf


class WindowsPlatform(Platform):
    name = "windows"

    def __init__(self, service_mode: bool = False) -> None:
        if not IS_WINDOWS:
            raise RuntimeError("WindowsPlatform needs Windows")
        self.service_mode = service_mode
        self._locked: Dict[int, bool] = {}
        self._logonui_cache = (0.0, set())     # (timestamp, session ids with LogonUI.exe)
        self._lock = threading.Lock()

    # -- helpers -----------------------------------------------------------------------------------------
    @staticmethod
    def console_session_id() -> Optional[int]:
        sid = _k32.WTSGetActiveConsoleSessionId()
        return None if sid == 0xFFFFFFFF else int(sid)

    def _username(self, sid: int) -> str:
        buf = _wts_query(sid, WTSUserName)
        if not buf:
            return ""
        try:
            return ctypes.wstring_at(buf.value)
        finally:
            _wts.WTSFreeMemory(buf)

    def _sessions_with_logonui(self) -> set:
        """LogonUI.exe runs in a session exactly while its lock / sign-in screen is shown."""
        import time
        import psutil
        ts, cached = self._logonui_cache
        if time.monotonic() - ts < 2.0:
            return cached
        found = set()
        for p in psutil.process_iter(["name", "pid"]):
            if (p.info["name"] or "").lower() == "logonui.exe":
                s = wintypes.DWORD()
                if _k32.ProcessIdToSessionId(p.info["pid"], ctypes.byref(s)):
                    found.add(int(s.value))
        self._logonui_cache = (time.monotonic(), found)
        return found

    # -- Platform API ------------------------------------------------------------------------------------
    def active_session(self) -> Optional[SessionInfo]:
        sid = self.console_session_id()
        if sid is None:
            return None
        user = self._username(sid)
        buf = _wts_query(sid, WTSSessionInfo)
        idle, state_active = 0.0, False
        if buf:
            try:
                info = WTSINFOW.from_address(buf.value)
                state_active = info.State == WTSActive
                if info.LastInputTime:
                    idle = max(0.0, (info.CurrentTime - info.LastInputTime) / 1e7)
            finally:
                _wts.WTSFreeMemory(buf)
        locked = self._locked.get(sid, False) or (sid in self._sessions_with_logonui())
        return SessionInfo(sid, user, bool(user) and state_active, locked, idle)

    def set_locked(self, session_id: int, locked: bool) -> None:
        self._locked[session_id] = locked

    def lock_session(self, session_id: int) -> bool:
        if self.service_mode:
            ok = bool(_wts.WTSDisconnectSession(None, session_id, False))
            if not ok:
                log.error("WTSDisconnectSession failed: %s", ctypes.get_last_error())
            return ok
        return bool(_u32.LockWorkStation())

    def notify(self, session_id: int, title: str, text: str, timeout: int = 15) -> None:
        MB_OK, MB_ICONINFORMATION, MB_SYSTEMMODAL, MB_SETFOREGROUND = 0, 0x40, 0x1000, 0x10000
        resp = wintypes.DWORD()
        try:
            _wts.WTSSendMessageW(None, session_id, title, len(title) * 2, text, len(text) * 2,
                                 MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND, timeout, ctypes.byref(resp), False)
        except Exception:
            log.exception("WTSSendMessageW failed")

    def launch_tray(self, session_id: int, command: List[str]) -> bool:
        """Start the tray in the child's session from the service (needs pywin32; LocalSystem has SeTcbPrivilege)."""
        try:
            import win32profile, win32process, win32ts, win32con, win32security  # type: ignore
            token = win32ts.WTSQueryUserToken(session_id)
            env = win32profile.CreateEnvironmentBlock(token, False)
            si = win32process.STARTUPINFO()
            si.lpDesktop = "winsta0\\default"
            hproc, hthread, _pid, _tid = win32process.CreateProcessAsUser(
                token, None, " ".join(f'"{c}"' if " " in c else c for c in command), None, None, False,
                win32con.CREATE_UNICODE_ENVIRONMENT, env, None, si)
            hproc.Close(); hthread.Close(); token.Close()
            return True
        except Exception:
            log.exception("launching the tray in session %s failed", session_id)
            return False


def default_platform(service_mode: bool = False) -> Platform:
    return WindowsPlatform(service_mode) if IS_WINDOWS else ConsolePlatform()
