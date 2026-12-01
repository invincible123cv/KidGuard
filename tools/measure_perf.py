#!/usr/bin/env python3
"""Agent CPU / RAM at idle and under load (report M4), >= 30 samples each.

    python tools/measure_perf.py --name openguard          # finds the agent process by command-line substring
    python tools/measure_perf.py --pid 1234 --qps 100 --dns-port 53

Idle: 1 sample per second for N seconds with no DNS traffic.  Load: the same sampling while this script sends DNS queries at the
chosen rate to the agent's proxy (a mix of allowed and blocked names).  CPU% is process CPU time / wall time over each 1 s interval
(psutil, can exceed 100% on multi-core).  RSS in MiB.  Report the numbers as they are - explaining a limit scores higher than hiding it.
"""
from __future__ import annotations

import argparse
import itertools
import threading
import time

import psutil

from _common import ROOT, fmt, save_report, summary
from dns_latency import query
from openguard_agent.dns.blocklist import load_categories


def find(name):
    me = psutil.Process().pid
    out = []
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        if p.pid != me and name.lower() in " ".join(p.info["cmdline"] or [p.info["name"] or ""]).lower() and "measure_perf" not in " ".join(p.info["cmdline"] or []):
            out.append(p)
    return out


def sample(procs, seconds):
    cpu, rss, thr = [], [], []
    for p in procs:
        p.cpu_percent(None)
    for _ in range(seconds):
        time.sleep(1.0)
        cpu.append(sum(p.cpu_percent(None) for p in procs))
        rss.append(sum(p.memory_info().rss for p in procs) / 2**20)
        thr.append(sum(p.num_threads() for p in procs))
    return cpu, rss, thr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", default="openguard")
    ap.add_argument("--pid", type=int)
    ap.add_argument("--samples", type=int, default=30)
    ap.add_argument("--qps", type=int, default=100)
    ap.add_argument("--dns-server", default="127.0.0.1")
    ap.add_argument("--dns-port", type=int, default=53)
    a = ap.parse_args()
    procs = [psutil.Process(a.pid)] if a.pid else find(a.name)
    if not procs:
        print("agent process not found (use --pid)"); return 2
    print("measuring", [(p.pid, p.name()) for p in procs])
    print(f"idle: {a.samples} s ...")
    idle = sample(procs, a.samples)
    cats = list(load_categories(ROOT / "data" / "categories.csv"))
    stop = threading.Event()
    sent = [0]

    def load():
        names = itertools.cycle(cats)
        interval = 1.0 / a.qps
        nxt = time.perf_counter()
        while not stop.is_set():
            query(a.dns_server, a.dns_port, next(names), timeout=1.0)
            sent[0] += 1
            nxt += interval
            time.sleep(max(0, nxt - time.perf_counter()))
    th = threading.Thread(target=load, daemon=True)
    th.start()
    print(f"load: {a.samples} s at ~{a.qps} queries/s ...")
    busy = sample(procs, a.samples)
    stop.set(); th.join(2)
    res = {"processes": [f"{p.pid} {p.name()}" for p in procs], "idle CPU (%)": summary(idle[0]), "idle RSS (MiB)": summary(idle[1]), "idle threads": summary(idle[2]),
           f"load CPU (%) @~{a.qps} qps": summary(busy[0]), "load RSS (MiB)": summary(busy[1]), "queries sent under load": sent[0]}
    for k, v in res.items():
        print(f"{k:28}", fmt(v) if isinstance(v, dict) else v)
    print("saved:", save_report("perf", "Agent resource usage", f"psutil sampling 1 Hz, {a.samples} samples idle and under load (~{a.qps} DNS queries/s from the same machine).", res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
