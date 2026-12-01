#!/usr/bin/env python3
"""Phase 2 acceptance against a RUNNING agent: >=95% of data/test_domains_50.txt blocked, 0 false positives on 20 education domains,
subdomains blocked, SafeSearch mapping, DoH canary.   A name counts as blocked when the answer is the sinkhole (127.0.0.1) or NXDOMAIN.

    python tools/dns_acceptance.py --server 127.0.0.1 --port 53
"""
from __future__ import annotations

import argparse
import sys

from _common import ROOT, save_report
from dns_latency import query
from openguard_agent.dns import packet as P


def is_blocked(server, port, name):
    dt, m = query(server, port, name)
    if m is None:
        return None
    if m.rcode == P.NXDOMAIN:
        return True
    return any(P.rr_ip(rr) in ("127.0.0.1", "::1") for rr in m.answers)


def load(path):
    return [l.strip() for l in (ROOT / "data" / path).read_text().splitlines() if l.strip() and not l.startswith("#")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=53)
    a = ap.parse_args()
    bl = {d: is_blocked(a.server, a.port, d) for d in load("test_domains_50.txt")}
    ed = {d: is_blocked(a.server, a.port, d) for d in load("test_domains_education_20.txt")}
    hit = sum(1 for v in bl.values() if v)
    fp = [d for d, v in ed.items() if v]
    unans = [d for d, v in {**bl, **ed}.items() if v is None]
    sub = is_blocked(a.server, a.port, "a.b.c." + next(iter(bl)).replace("www.", ""))
    canary = is_blocked(a.server, a.port, "use-application-dns.net")
    dt, m = query(a.server, a.port, "www.google.com")
    ss = [rr.target for rr in (m.answers if m else []) if rr.rtype == P.CNAME]
    res = {"blocked": f"{hit}/{len(bl)} ({100 * hit / len(bl):.0f}%)  [need >= 95%]", "false positives on education": f"{len(fp)}/{len(ed)} {fp}  [need 0]",
           "subdomain of a blocked domain blocked": sub, "Firefox DoH canary NXDOMAIN": canary, "unanswered queries": unans,
           "SafeSearch CNAME for www.google.com": ss or "none (is safesearch on?)"}
    for k, v in res.items():
        print(f"{k:42} {v}")
    print("saved:", save_report("dns_acceptance", "DNS acceptance run", "data/test_domains_50.txt and data/test_domains_education_20.txt through the running proxy.", res))
    return 0 if hit / len(bl) >= 0.95 and not fp else 1


if __name__ == "__main__":
    sys.exit(main())
