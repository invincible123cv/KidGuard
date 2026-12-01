#!/usr/bin/env python3
"""DNS latency (report M4): time for a stub-resolver query, p50/p95 over >= 30 samples, cold and warm.

Measure TWICE and compare:
    python tools/dns_latency.py --server 1.1.1.1                 # without the agent (direct to an upstream resolver)
    python tools/dns_latency.py --server 127.0.0.1 --port 53     # through the agent's DNS proxy

Method: N distinct domains from data/categories.csv (allowed categories only) are queried once (cold = cache miss at the
agent) and once more (warm = answered from the agent's TTL cache).  Each query is a fresh UDP socket, timed with
time.perf_counter() around sendto()/recvfrom().  Blocked-domain answers are timed separately (answered locally, no upstream).
"""
from __future__ import annotations

import argparse
import socket
import time
from pathlib import Path

from _common import ROOT, fmt, save_report, summary
from openguard_agent.dns import packet as P
from openguard_agent.dns.blocklist import load_categories


def query(server, port, name, qtype=P.A, timeout=3.0):
    q = P.make_query(name, qtype, id_=int(time.time() * 1000) & 0xFFFF)
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(q, (server, port))
        try:
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            return None, None
        dt = (time.perf_counter() - t0) * 1000
    return dt, P.parse(data)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--samples", type=int, default=50)
    ap.add_argument("--label", default="", help="label for the report file, e.g. 'with-agent'")
    ap.add_argument("--blocked-sample", default="www.facebook.com", help="a name the agent blocks (timed separately)")
    a = ap.parse_args()
    cats = load_categories(ROOT / "data" / "categories.csv")
    names = [d for d, c in cats.items() if c in ("education", "uncategorised", "entertainment") and "." in d][: a.samples]
    cold, warm, lost = [], [], 0
    for n in names:
        dt, _ = query(a.server, a.port, n)
        if dt is None:
            lost += 1
        else:
            cold.append(dt)
    for n in names:
        dt, _ = query(a.server, a.port, n)
        if dt is not None:
            warm.append(dt)
    blocked = [dt for dt, _ in (query(a.server, a.port, a.blocked_sample) for _ in range(30)) if dt is not None]
    res = {"server": f"{a.server}:{a.port}", "samples requested": len(names), "timeouts (cold)": lost,
           "cold (ms)": summary(cold), "warm (ms)": summary(warm), "blocked-name answer (ms)": summary(blocked)}
    for k in ("cold (ms)", "warm (ms)", "blocked-name answer (ms)"):
        print(f"{k:28} {fmt(res[k])}")
    print("saved:", save_report(f"dns_latency_{a.label or 'run'}", f"DNS latency - {a.label or a.server}",
                                "30+ distinct names, cold then warm, fresh UDP socket per query, perf_counter around sendto/recvfrom.", res))
    if len(cold) < 30:
        print(f"WARNING: only {len(cold)} successful cold samples (need >= 30). Check the server/port or the internet.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
