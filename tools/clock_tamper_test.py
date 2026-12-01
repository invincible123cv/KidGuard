#!/usr/bin/env python3
"""Clock tampering test (report M6; Phase 1 "done when": system clock set back 3 hours does not increase remaining quota, an event is recorded).

Two modes:

  (default)  SIMULATION - drives the real TrustedClock/Engine with simulated clocks.  Deterministic; runs anywhere.
             Scenarios: clock back 3 h, forward 1 day, creeping clock (+4 s per second), small NTP step, server-time mismatch.

  --live     LIVE on your TEST VM (administrator PowerShell, agent service running, child session active):
             reads remaining time from the agent, sets the Windows clock back 3 hours, waits, reads again, then puts the clock back
             (adding the elapsed real time).  Prints a before/after table.  Only run on a machine you own.
                 python tools/clock_tamper_test.py --live --yes-this-is-my-test-machine
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from _common import save_report


def simulate() -> dict:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
    from tests.helpers import FakeTime, make_engine, outbox_types, run_ticks
    from openguard_agent.policy import default_local_policy
    rows = {}
    quota = {"quota": {"weekday_minutes": 60, "weekend_minutes": 60}}

    def fresh():
        t = FakeTime()
        d = Path(tempfile.mkdtemp())
        eng, plat = make_engine(d, t, quota)
        run_ticks(eng, t, 120)
        return t, eng

    t, eng = fresh()
    before = eng.decision.remaining_seconds
    t.set_wall(t.wall - 3 * 3600); run_ticks(eng, t, 10)
    ev = [e for e in outbox_types(eng) if e[0] == "tamper"]
    rows["clock set back 3 h"] = {"remaining before (s)": before, "remaining 10 s later (s)": eng.decision.remaining_seconds,
                                  "quota increased": eng.decision.remaining_seconds > before, "events": ev, "clock_suspect": eng.clock.suspect}
    t, eng = fresh(); before = eng.tracker.used
    t.set_wall(t.wall + 86400); run_ticks(eng, t, 5)
    rows["clock forward 1 day"] = {"used before (s)": int(before), "used after (s)": int(eng.tracker.used), "day reset": eng.tracker.used < before,
                                   "events": [e for e in outbox_types(eng) if e[0] == "tamper"]}
    t, eng = fresh()
    caught = None
    for i in range(60):
        t.advance(1); t.set_wall(t.wall + 4); eng.tick()
        if eng.clock.suspect:
            caught = i + 1; break
    rows["creeping clock (+4 s every second)"] = {"detected after (s)": caught}
    t, eng = fresh(); t.set_wall(t.wall + 2); run_ticks(eng, t, 3)
    rows["small NTP step (+2 s)"] = {"tamper events": [e for e in outbox_types(eng) if e[0] == "tamper"]}
    t, eng = fresh(); eng.server_time(t.wall + 3600, 0.05)
    rows["server time 1 h ahead"] = {"events": [e for e in outbox_types(eng) if e[0] == "tamper"]}
    return rows


def live() -> dict:
    from openguard_agent.config import default_data_dir
    from openguard_agent.ipc.client import IpcClient
    ipc = IpcClient(default_data_dir())
    st0 = ipc.state()
    print("before:", {k: st0.get(k) for k in ("state", "remaining_seconds", "used_seconds", "clock_suspect")})
    t_real = time.time()
    delta = -3 * 3600
    if os.name == "nt":
        subprocess.run(["powershell", "-NoProfile", "-Command", f"Set-Date -Adjust (New-TimeSpan -Hours -3) | Out-Null"], check=True)
    else:
        subprocess.run(["date", "-s", f"@{int(time.time() + delta)}"], check=True)
    time.sleep(15)
    st1 = ipc.state()
    print("15 s after setting the clock back 3 h:", {k: st1.get(k) for k in ("state", "remaining_seconds", "used_seconds", "clock_suspect")})
    elapsed = time.time() - t_real
    restore = 3 * 3600
    if os.name == "nt":
        subprocess.run(["powershell", "-NoProfile", "-Command", f"Set-Date -Adjust (New-TimeSpan -Hours 3) | Out-Null"], check=True)
    else:
        subprocess.run(["date", "-s", f"@{int(time.time() + restore)}"], check=True)
    time.sleep(5)
    st2 = ipc.state()
    print("clock restored:", {k: st2.get(k) for k in ("state", "remaining_seconds", "used_seconds", "clock_suspect")})
    return {"before": st0, "after_set_back": st1, "after_restore": st2,
            "remaining did not increase": (st1.get("remaining_seconds") or 0) <= (st0.get("remaining_seconds") or 0),
            "clock_suspect raised": st1.get("clock_suspect"), "note": "check the dashboard / outbox for the tamper event clock_backward"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--yes-this-is-my-test-machine", action="store_true")
    a = ap.parse_args()
    if a.live:
        if not a.yes_this_is_my_test_machine:
            print("Refusing: --live changes the system clock. Add --yes-this-is-my-test-machine on YOUR test VM."); return 2
        res = live(); name = "clock_tamper_live"
    else:
        res = simulate(); name = "clock_tamper_sim"
    import json
    print(json.dumps(res, indent=2, default=str))
    flat = {k: (json.dumps(v, default=str) if isinstance(v, (dict, list)) else v) for k, v in res.items()}
    print("saved:", save_report(name, "Clock tamper test (M6)", "see tools/clock_tamper_test.py docstring", flat))
    if not a.live:
        ok = (not res["clock set back 3 h"]["quota increased"]) and res["clock set back 3 h"]["events"] and not res["clock forward 1 day"]["day reset"]
        print("RESULT:", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
