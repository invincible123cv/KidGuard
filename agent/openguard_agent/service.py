"""Windows service (pywin32), runs as LocalSystem.

    python -m openguard_agent.service install      (admin PowerShell; install_service.ps1 does this + recovery options)
    python -m openguard_agent.service start | stop | remove | debug

Debug the logic first as a normal script (``python -m openguard_agent run``); only test as a service once that works.

The service has no UI (session 0).  Everything session-specific goes through the WTS APIs in winplat.py; session lock/unlock
events (SERVICE_CONTROL_SESSIONCHANGE) feed the "locked" state so locked time is not counted.
"""
from __future__ import annotations

import logging
import subprocess
import sys

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
    HAVE_PYWIN32 = True
except ImportError:                                   # not on Windows / pywin32 missing: the module still imports (tests)
    HAVE_PYWIN32 = False
    win32serviceutil = None

SERVICE_NAME = "OpenGuardKids"
WTS_SESSION_LOGON, WTS_SESSION_LOGOFF, WTS_SESSION_LOCK, WTS_SESSION_UNLOCK = 5, 6, 7, 8

if HAVE_PYWIN32:
    class OpenGuardService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = "OpenGuard Kids Agent"
        _svc_description_ = "Parental screen-time control with full transparency to the child. Visible in the system tray; never hidden."

        def __init__(self, args) -> None:
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.runtime = None

        def GetAcceptedControls(self):
            rc = win32serviceutil.ServiceFramework.GetAcceptedControls(self)
            return rc | win32service.SERVICE_ACCEPT_SESSIONCHANGE

        def SvcOtherEx(self, control, event_type, data) -> None:
            if control == win32service.SERVICE_CONTROL_SESSIONCHANGE and self.runtime is not None:
                try:
                    session_id = data[0]
                    if event_type == WTS_SESSION_LOCK:
                        self.runtime.platform.set_locked(session_id, True)
                    elif event_type in (WTS_SESSION_UNLOCK, WTS_SESSION_LOGON):
                        self.runtime.platform.set_locked(session_id, False)
                    elif event_type == WTS_SESSION_LOGOFF:
                        self.runtime.platform.set_locked(session_id, False)
                except Exception:
                    logging.getLogger("openguard.service").exception("session change handling failed")

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self) -> None:
            from .config import AgentConfig
            from .logsetup import setup
            from .runtime import AgentRuntime
            from .winplat import WindowsPlatform
            cfg = AgentConfig.load()
            setup(cfg.path, to_file=True)
            log = logging.getLogger("openguard.service")
            servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
            try:
                self.runtime = AgentRuntime(cfg, WindowsPlatform(service_mode=True), service_mode=True)
                self.runtime.start()
                while win32event.WaitForSingleObject(self.hWaitStop, 1000) == win32event.WAIT_TIMEOUT:
                    if self.runtime.stop_event.is_set():
                        break
            except Exception:
                log.exception("service crashed")          # SCM recovery options restart us
                raise
            finally:
                reason = ""
                if self.runtime is not None:
                    reason = self.runtime.stop_reason
                    self.runtime.stop()                  # restores DNS on every path
                if reason in ("uninstall", "tray_cannot_display"):
                    # authorised uninstall / cannot show the tray (no hidden mode): do not come back after a restart
                    subprocess.run(["sc.exe", "config", SERVICE_NAME, "start=", "disabled"], capture_output=True, creationflags=0x08000000)
                servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STOPPED, (self._svc_name_, ""))


def main() -> None:
    if not HAVE_PYWIN32:
        sys.exit("pywin32 is required (pip install pywin32) - on Windows only")
    if len(sys.argv) == 1:                                # started by the Service Control Manager (frozen exe or python)
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OpenGuardService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OpenGuardService, serviceClassString="openguard_agent.service.OpenGuardService")


if __name__ == "__main__":
    main()
