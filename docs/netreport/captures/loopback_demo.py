#!/usr/bin/env python3
"""Loopback demonstration of the OpenGuard Kids DNS proxy (report M1).

What this does (Linux/macOS/Windows, no network needed):
  * starts the REAL DNSProxy + Blocklist + BlockPageServer from agent/openguard_agent with the REAL data/ lists and the
    shipped default 6-11 profile,
  * points the proxy at a tiny stub "upstream resolver" on 127.0.0.1 that answers 203.0.113.7 (RFC 5737 TEST-NET-3) for every A query,
  * sends a fixed sequence of queries (allowed, blocked, subdomain, SafeSearch, DoH canary, TCP, cache, exempt),
  * (Linux only, needs root) records the packets on `lo` with a 40-line AF_PACKET sniffer and writes loopback_capture.pcap,
    which opens in Wireshark.  tcpdump/Wireshark are NOT required.

It is NOT a measurement of a Windows machine and uses no real upstream resolver.  The student's own Wireshark capture on the
Windows VM (see TEMPLATE_wireshark_notes.md) is the evidence that counts for M1; this script shows what to expect.

    python docs/netreport/captures/loopback_demo.py            # prints the transcript
    sudo python3 docs/netreport/captures/loopback_demo.py --pcap docs/netreport/captures/loopback_capture.pcap
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agent"))

from openguard_agent.dns import packet as P                      # noqa: E402
from openguard_agent.dns.blocklist import Blocklist              # noqa: E402
from openguard_agent.dns.blockpage import BlockPageServer        # noqa: E402
from openguard_agent.dns.doh import DohBlocker                   # noqa: E402
from openguard_agent.dns.proxy import DNSProxy                   # noqa: E402
from openguard_agent.policy import default_local_policy, parse_policy   # noqa: E402

DATA = ROOT / "data"
STUB_ANSWER = "203.0.113.7"


# ---------------------------------------------------------------------------------------------- stub upstream
class StubUpstream:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.3)
        self.port = self.sock.getsockname()[1]
        self.seen = []
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while self.running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                m = P.parse(data)
            except P.DNSError:
                continue
            q = m.questions[0]
            self.seen.append(f"{q.name} {P.TYPE_NAMES.get(q.qtype, q.qtype)}")
            ans = [P.rr_a(q.name, STUB_ANSWER, 120)] if q.qtype == P.A else []
            self.sock.sendto(P.build(P.make_response(m, P.NOERROR, ans)), addr)

    def close(self) -> None:
        self.running = False
        self.sock.close()


# ---------------------------------------------------------------------------------------------- AF_PACKET sniffer (Linux, root)
class Sniffer:
    def __init__(self, ports) -> None:
        self.ports, self.frames, self.running, self.ok = set(ports), [], False, False
        self.markers = []
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            self.sock.bind(("lo", 0))
            self.sock.settimeout(0.2)
            self.ok = True
        except (AttributeError, PermissionError, OSError):
            self.sock = None

    def start(self) -> None:
        if not self.ok:
            return
        self.running = True
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self) -> None:
        while self.running:
            try:
                frame, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if addr[2] != 4:                       # PACKET_OUTGOING only: on "lo" each packet is also delivered as PACKET_HOST
                continue
            if len(frame) < 34 or frame[12:14] != b"\x08\x00":      # IPv4 only (the demo queries 127.0.0.1)
                continue
            ihl = (frame[14] & 0x0F) * 4
            proto = frame[14 + 9]
            if proto not in (6, 17):
                continue
            sport, dport = struct.unpack("!HH", frame[14 + ihl:14 + ihl + 4])
            if sport in self.ports or dport in self.ports:
                self.frames.append((time.time(), frame))

    def mark(self, text: str) -> None:
        self.markers.append((time.time(), text))

    def stop(self) -> None:
        self.running = False
        time.sleep(0.4)
        if self.sock:
            self.sock.close()

    def write_pcap(self, path: Path) -> None:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))          # Ethernet link type
            for ts, frame in self.frames:
                s, us = int(ts), int((ts % 1) * 1e6)
                f.write(struct.pack("<IIII", s, us, len(frame), len(frame)) + frame)

    def table(self, names) -> str:
        """Human-readable annotation of every captured packet (src -> dst, protocol, DNS summary)."""
        rows, mi = [], 0
        mk = sorted(self.markers)
        t0 = self.frames[0][0] if self.frames else 0
        for ts, frame in self.frames:
            while mi < len(mk) and mk[mi][0] <= ts:
                rows.append(f"--- {mk[mi][1]}")
                mi += 1
            ihl = (frame[14] & 0x0F) * 4
            proto = frame[14 + 9]
            src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
            l4 = frame[14 + ihl:]
            sport, dport = struct.unpack("!HH", l4[:4])
            if proto == 17:
                payload, kind = l4[8:], "UDP"
            else:
                doff = (l4[12] >> 4) * 4
                flags = l4[13]
                fl = ",".join(n for b, n in ((2, "SYN"), (16, "ACK"), (8, "PSH"), (1, "FIN"), (4, "RST")) if flags & b)
                payload, kind = l4[doff:], f"TCP[{fl}]"
                if payload:
                    payload = payload[2:]                       # strip the 2-byte DNS-over-TCP length prefix
            desc = ""
            if payload:
                try:
                    m = P.parse(payload)
                    q = m.questions[0]
                    qs = f"{q.name} {P.TYPE_NAMES.get(q.qtype, q.qtype)}"
                    if m.qr:
                        rc = {0: "NOERROR", 3: "NXDOMAIN"}.get(m.rcode, str(m.rcode))
                        ans = ", ".join(self._rr(r) for r in m.answers) or "no answer records"
                        desc = f"id=0x{m.id:04x} RESPONSE {qs} {rc}: {ans}"
                    else:
                        desc = f"id=0x{m.id:04x} QUERY    {qs}"
                except P.DNSError:
                    desc = f"{len(payload)} bytes (not DNS)"
            ep = lambda a, p: f"{a}:{names.get(p, p)}"
            rows.append(f"{(ts - t0) * 1000:8.2f} ms  {ep(src, sport):>22} -> {ep(dst, dport):<22} {kind:<14} {desc}")
        while mi < len(mk):
            rows.append(f"--- {mk[mi][1]}")
            mi += 1
        return "\n".join(rows)

    @staticmethod
    def _rr(r) -> str:
        t = P.TYPE_NAMES.get(r.rtype, r.rtype)
        return f"CNAME->{r.target}" if r.rtype == P.CNAME else f"{t} {P.rr_ip(r)}"


# ---------------------------------------------------------------------------------------------- helpers
def default_profile():
    prof = json.loads((DATA / "default_profile_6_11.json").read_text())
    prof.pop("_comment", None)
    d = default_local_policy("demo-child")
    d.update(prof)
    d["set_by"] = "Mom"
    return parse_policy(d)


def ask(port, name, qtype=P.A, tcp=False, id_=None):
    q = P.make_query(name, qtype, id_=id_ if id_ is not None else (hash(name) & 0xFFFF))
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(struct.pack("!H", len(q)) + q)
            ln = struct.unpack("!H", s.recv(2))[0]
            data = b""
            while len(data) < ln:
                data += s.recv(ln - len(data))
        return P.parse(data)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(q, ("127.0.0.1", port))
        return P.parse(s.recvfrom(4096)[0])


def show(m) -> str:
    rc = {0: "NOERROR", 3: "NXDOMAIN"}.get(m.rcode, str(m.rcode))
    if not m.answers:
        return f"{rc}, no answer records"
    return f"{rc}: " + ", ".join(Sniffer._rr(r) for r in m.answers)


def hexdump(b: bytes) -> str:
    out = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        out.append(f"  {i:04x}  {chunk.hex(' '):<47}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)}")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", help="write the packets seen on the loopback interface to this .pcap file (Linux, root)")
    a = ap.parse_args()

    up = StubUpstream()
    bl = Blocklist.from_files(DATA)
    bl.apply_policy(default_profile())
    events = []
    px = DNSProxy(bl, lambda: [f"127.0.0.1:{up.port}"], DohBlocker.from_file(DATA / "doh_endpoints.txt"),
                  on_block=lambda n, d: events.append(f"blocked_domain  {n}  ({d.source}:{d.category or d.matched})"),
                  on_query=lambda n: events.append(f"domain_query    {n}"), listen="127.0.0.1", port=0)
    px.start()
    bp = BlockPageServer(lambda host: bl.explain(bl.decide(host), "Mom"), lambda h: events.append(f"unlock_request  domain:{h}"), "127.0.0.1", 0)
    bp.start()
    names = {px.port: "PROXY", up.port: "UPSTREAM"}
    sn = Sniffer([px.port, up.port]) if a.pcap else None
    if sn:
        if not sn.ok:
            print("(AF_PACKET sniffer unavailable: need Linux + root. Continuing without a pcap.)")
        sn.start()
        time.sleep(0.3)
    mark = (lambda t: sn.mark(t)) if sn else (lambda t: None)

    print(f"proxy 127.0.0.1:{px.port}   stub upstream 127.0.0.1:{up.port} (answers {STUB_ANSWER} to every A query)   block page 127.0.0.1:{bp.port}")
    print(f"blocklist: {len(bl)} categorised domains; policy: default 6-11 profile (social=block, games=block, education=allow)\n")

    def step(title, fn):
        seen0 = len(up.seen)
        mark(title)
        print(f"== {title}")
        fn()
        new = up.seen[seen0:]
        print(f"   upstream saw: {new if new else 'nothing (answered locally)'}\n")
        time.sleep(0.05)

    step("1 allowed name, cold cache: khanacademy.org A", lambda: print("   answer:", show(ask(px.port, "khanacademy.org", id_=0x1001))))
    step("2 blocked name: www.facebook.com A / AAAA / HTTPS", lambda: [print(f"   {t:5}", show(ask(px.port, "www.facebook.com", q, id_=0x2000 + q))) for t, q in (("A", P.A), ("AAAA", P.AAAA), ("HTTPS", P.HTTPS))])
    step("3 subdomain of a blocked domain: a.b.c.facebook.com A", lambda: print("   answer:", show(ask(px.port, "a.b.c.facebook.com", id_=0x3001))))
    step("4 label boundary: notfacebook.com A (must NOT be blocked)", lambda: print("   answer:", show(ask(px.port, "notfacebook.com", id_=0x3002))))
    step("5 SafeSearch: www.google.com A", lambda: print("   answer:", show(ask(px.port, "www.google.com", id_=0x4001))))
    step("6 DoH canary and DoH endpoint: use-application-dns.net, dns.google", lambda: [print(f"   {n:26}", show(ask(px.port, n, id_=0x5000 + i))) for i, n in enumerate(("use-application-dns.net", "dns.google"))])
    step("7 TCP transport: www.facebook.com (blocked) and khanacademy.org (cached)", lambda: [print(f"   {n:20}", show(ask(px.port, n, tcp=True, id_=0x6000 + i))) for i, n in enumerate(("www.facebook.com", "khanacademy.org"))])
    step("8 TTL cache: khanacademy.org again", lambda: print("   answer:", show(ask(px.port, "khanacademy.org", id_=0x7001))))
    step("9 exempt (OS update) name: windowsupdate.com (never blocked, never logged)", lambda: print("   answer:", show(ask(px.port, "windowsupdate.com", id_=0x8001))))

    def block_page():
        req = urllib.request.Request(f"http://127.0.0.1:{bp.port}/", headers={"Host": "www.facebook.com"})
        body = urllib.request.urlopen(req, timeout=3).read().decode()
        import re
        text = re.sub(r"<style.*?</style>|<form.*?</form>", "", body, flags=re.S)
        text = re.sub(r"<[^>]+>", " ", text)
        print("   block page text:", " ".join(text.split()))
    step("10 block page (what a child sees for http://www.facebook.com)", block_page)

    if sn:
        sn.stop()

    # ---- 11: the watchdog self-test (DNSProxy.healthy) with a cold cache: upstream answering vs. upstream silently dropping packets
    def fresh_proxy(upstream_port):
        px2 = DNSProxy(bl, lambda: [f"127.0.0.1:{upstream_port}"], DohBlocker.from_file(DATA / "doh_endpoints.txt"),
                       on_query=lambda n: events.append(f"domain_query    {n}   <-- from the watchdog probe"), listen="127.0.0.1", port=0)
        px2.start()
        return px2
    pa = fresh_proxy(up.port)
    t0 = time.perf_counter(); ok_up = pa.healthy(); dt_up = time.perf_counter() - t0
    pa.stop()
    hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)       # a resolver that is reachable but never answers (= network outage)
    hole.bind(("127.0.0.1", 0))
    pb = fresh_proxy(hole.getsockname()[1])
    t0 = time.perf_counter(); ok_down = pb.healthy(); dt_down = time.perf_counter() - t0
    pb.stop()
    hole.close()
    up.close()
    print(f"== 11 watchdog self-test DNSProxy.healthy() on a proxy with a COLD cache:")
    print(f"   upstream answering          -> {ok_up}  ({dt_up * 1000:.1f} ms)")
    print(f"   upstream silent (outage)    -> {ok_down}  ({dt_down:.1f} s)   <-- the probe name health.openguard.invalid is forwarded upstream\n")

    print("== proxy counters:", json.dumps(px.stats))
    print("== raw proxy hook calls (the engine later de-duplicates: blocked_domain within 10 s, domain_query within 60 s):")
    for e in events:
        print("   ", e)
    print("\n== wire bytes of ONE blocked response (www.facebook.com A) as received by the client socket")
    q = P.make_query("www.facebook.com", P.A, id_=0xBEEF)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(q, ("127.0.0.1", px.port))
        raw = s.recvfrom(4096)[0]
    print("query:\n" + hexdump(q) + "\nresponse:\n" + hexdump(raw))

    if sn and sn.ok:
        print(f"\n== packets captured on lo by the AF_PACKET sniffer ({len(sn.frames)} frames; PROXY = proxy port, UPSTREAM = stub resolver port)")
        print(sn.table(names))
        sn.write_pcap(Path(a.pcap))
        print(f"\npcap written: {a.pcap}")
    px.stop()
    bp.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
