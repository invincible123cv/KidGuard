#!/usr/bin/env python3
"""Dashboard -> agent latency (Phase 5 "done when": policy within 60 s, urgent command within 5 s; report M4).

Run this ON THE CHILD'S VM (same clock for send and observe, so no clock-sync problem) with the agent enrolled to the server:

    python tools/measure_latency.py --server https://HOST:8443 --email parent@example.com --child-id <uuid> --mode command --samples 30
    python tools/measure_latency.py ... --mode policy  --samples 30

command mode: POST /commands add_minutes(1) and poll the agent's local IPC until `remaining_seconds` jumps up by ~60 s.
policy  mode: PUT a new policy version (quota alternates by 1 minute) and poll the IPC until `policy_version` changes.
The password is read with getpass (never put on the command line).  Latency = time from sending the request to observing the change, measured with
time.perf_counter() on this machine.  The server also stores issued_at/sent_at/acked_at for each command (GET .../commands) - quote both.
"""
from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import ssl
import time
import urllib.request

from _common import fmt, save_report, summary
from openguard_agent.config import default_data_dir
from openguard_agent.ipc.client import IpcClient


class Parent:
    def __init__(self, base, pin_insecure):
        ctx = ssl.create_default_context()
        if pin_insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE                 # lab self-signed cert; the AGENT is the one that pins
        self.base = base.rstrip("/")
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.HTTPSHandler(context=ctx))
        self.csrf = ""

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", "X-CSRF-Token": self.csrf})
        with self.op.open(req, timeout=20) as r:
            raw = r.read()
            return json.loads(raw) if raw else None

    def login(self, email, pw):
        self.csrf = self.call("POST", "/api/v1/parent/auth/login", {"login": email, "password": pw})["csrf_token"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True)
    ap.add_argument("--email", required=True)
    ap.add_argument("--child-id", required=True)
    ap.add_argument("--mode", choices=["command", "policy"], default="command")
    ap.add_argument("--samples", type=int, default=30)
    ap.add_argument("--timeout", type=float, default=90)
    ap.add_argument("--data-dir", default=str(default_data_dir()))
    ap.add_argument("--insecure-lab-cert", action="store_true", help="accept the self-signed server certificate for THIS tool (lab only)")
    a = ap.parse_args()
    p = Parent(a.server, a.insecure_lab_cert)
    p.login(a.email, getpass.getpass("Parent password: "))
    ipc = IpcClient(a.data_dir)
    lat, missed = [], 0
    pol = p.call("GET", f"/api/v1/parent/children/{a.child_id}/policy")
    flip = 0
    for i in range(a.samples):
        st = ipc.state()
        t0 = time.perf_counter()
        if a.mode == "command":
            base = st.get("remaining_seconds") or 0
            p.call("POST", f"/api/v1/parent/children/{a.child_id}/commands", {"cmd": "add_minutes", "minutes": 1})
            ok = lambda s: (s.get("remaining_seconds") or 0) > base + 30
        else:
            flip ^= 1
            body = {k: pol[k] for k in ("timezone", "quota", "schedule", "app_rules", "app_budgets", "domain_rules", "categories", "exempt_domains", "safesearch", "block_doh", "offline_expiry_days")}
            body["quota"] = {"weekday_minutes": pol["quota"]["weekday_minutes"] + flip, "weekend_minutes": pol["quota"]["weekend_minutes"]}
            ver = p.call("PUT", f"/api/v1/parent/children/{a.child_id}/policy", body)["version"]
            ok = lambda s, ver=ver: s.get("policy_version", 0) >= ver
        while time.perf_counter() - t0 < a.timeout:
            time.sleep(0.1)
            if ok(ipc.state()):
                lat.append(time.perf_counter() - t0)
                break
        else:
            missed += 1
        print(f"{i + 1:2}/{a.samples}  {lat[-1]:.2f} s" if lat and len(lat) == i + 1 - missed else f"{i + 1:2}/{a.samples}  TIMEOUT")
        time.sleep(2)
    res = {"mode": a.mode, "latency (s)": summary(lat), "timeouts": missed, "target": "< 5 s (command) / < 60 s (policy)"}
    print(fmt(res["latency (s)"], " s"))
    print("saved:", save_report(f"latency_{a.mode}", f"Dashboard -> agent latency ({a.mode})", "HTTP request from this machine; polling the agent's local IPC every 100 ms; perf_counter on one clock.", res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
