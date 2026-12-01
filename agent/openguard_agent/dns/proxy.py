"""UDP + TCP DNS filtering proxy (default 127.0.0.1:53).

Per query:  exempt list -> DoH block -> blocklist -> SafeSearch -> forward to upstream (with a small TTL cache).
Blocked names get a *visible* answer: A 127.0.0.1 / AAAA ::1 (the local block-page server explains why) or NXDOMAIN.
"""
from __future__ import annotations

import logging
import socket
import socketserver
import struct
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple

from . import packet as P
from .blocklist import Blocklist, DomainDecision
from .doh import DohBlocker
from .safesearch import safesearch_target

log = logging.getLogger("openguard.dns")


class TTLCache:
    def __init__(self, max_items: int = 2048) -> None:
        self._d: "OrderedDict[tuple, Tuple[float, bytes]]" = OrderedDict()
        self._max = max_items
        self._lock = threading.Lock()

    def get(self, key: tuple) -> Optional[bytes]:
        with self._lock:
            v = self._d.get(key)
            if not v:
                return None
            if v[0] < time.monotonic():
                del self._d[key]
                return None
            self._d.move_to_end(key)
            return v[1]

    def put(self, key: tuple, data: bytes, ttl: float) -> None:
        with self._lock:
            self._d[key] = (time.monotonic() + ttl, data)
            self._d.move_to_end(key)
            while len(self._d) > self._max:
                self._d.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._d.clear()


class DNSProxy:
    def __init__(self,
                 blocklist: Blocklist,
                 upstreams: Callable[[], List[str]],
                 doh: Optional[DohBlocker] = None,
                 enforcing: Callable[[], bool] = lambda: True,
                 safesearch: Callable[[], bool] = lambda: True,
                 block_doh: Callable[[], bool] = lambda: True,
                 on_block: Optional[Callable[[str, DomainDecision], None]] = None,
                 on_query: Optional[Callable[[str], None]] = None,
                 listen: str = "127.0.0.1", port: int = 53, blocked_mode: str = "sinkhole",
                 sinkhole_v4: str = "127.0.0.1", sinkhole_v6: str = "::1",
                 timeout: float = 2.0, workers: int = 16) -> None:
        self.blocklist = blocklist
        self.upstreams = upstreams
        self.doh = doh or DohBlocker()
        self.enforcing = enforcing
        self.safesearch = safesearch
        self.block_doh = block_doh
        self.on_block = on_block
        self.on_query = on_query
        self.listen, self.port = listen, port
        self.blocked_mode = blocked_mode
        self.sinkhole_v4, self.sinkhole_v6 = sinkhole_v4, sinkhole_v6
        self.timeout = timeout
        self.cache = TTLCache()
        self.stats = {"queries": 0, "blocked": 0, "forwarded": 0, "cache_hits": 0, "safesearch": 0, "doh_blocked": 0, "errors": 0}
        self.latencies_ms: List[float] = []
        self._socks: List[socket.socket] = []
        self._tcp: List[socketserver.BaseServer] = []
        self._threads: List[threading.Thread] = []
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dns")
        self._running = False

    # ---------------------------------------------------------------- core handling
    def handle(self, data: bytes, via_tcp: bool = False) -> Optional[bytes]:
        t0 = time.perf_counter()
        try:
            return self._handle(data, via_tcp)
        except Exception:                                   # never crash the resolver; the child must keep internet
            self.stats["errors"] += 1
            log.exception("dns handler error")
            try:
                return self._forward(data, via_tcp)
            except Exception:
                return None
        finally:
            self.stats["queries"] += 1
            self.latencies_ms.append((time.perf_counter() - t0) * 1000)
            if len(self.latencies_ms) > 5000:
                del self.latencies_ms[:2500]

    def _handle(self, data: bytes, via_tcp: bool) -> Optional[bytes]:
        try:
            q = P.parse(data)
        except P.DNSError:
            return self._forward(data, via_tcp)             # not parseable: do not break the client, just relay
        if q.qr or not q.questions or q.opcode != 0:
            return self._forward(data, via_tcp)
        question = q.questions[0]
        name = P.normalize(question.name)
        if not self.enforcing():
            return self._forward(data, via_tcp)

        decision = self.blocklist.decide(name)
        if decision.action == "exempt":
            return self._forward(data, via_tcp)             # never blocked, never logged

        if self.block_doh() and self.doh.is_doh(name):
            self.stats["doh_blocked"] += 1
            return P.build(P.make_response(q, P.NXDOMAIN))

        if decision.blocked:
            self.stats["blocked"] += 1
            if self.on_block:
                try:
                    self.on_block(name, decision)
                except Exception:
                    log.exception("on_block failed")
            return P.build(self._blocked_answer(q, name))

        if self.safesearch() and question.qtype in (P.A, P.AAAA):
            ss = safesearch_target(name)
            if ss:
                resp = self._safesearch_answer(q, name, ss)
                if resp:
                    self.stats["safesearch"] += 1
                    return resp

        if self.on_query and decision.action == "allow":
            try:
                self.on_query(name)
            except Exception:
                log.exception("on_query failed")
        return self._forward_cached(data, q, via_tcp)

    # ---------------------------------------------------------------- answers
    def _blocked_answer(self, q: P.Message, name: str) -> P.Message:
        qt = q.questions[0].qtype
        if self.blocked_mode == "nxdomain":
            return P.make_response(q, P.NXDOMAIN)
        if qt == P.A:
            return P.make_response(q, P.NOERROR, [P.rr_a(name, self.sinkhole_v4)])
        if qt == P.AAAA:
            return P.make_response(q, P.NOERROR, [P.rr_aaaa(name, self.sinkhole_v6)])
        return P.make_response(q, P.NOERROR, [])            # HTTPS/SVCB/others: NODATA -> browser falls back to A/AAAA

    def _resolve_target(self, target: str, qtype: int) -> List[P.RR]:
        wire = P.make_query(target, qtype, id_=0x5353)
        try:
            resp = P.parse(self._forward(wire, False) or b"")
        except Exception:
            return []
        return [rr for rr in resp.answers if rr.rtype == qtype]

    def _safesearch_answer(self, q: P.Message, name: str, ss: Tuple[str, str]) -> Optional[bytes]:
        target, fallback = ss
        qt = q.questions[0].qtype
        addrs = self._resolve_target(target, qt)
        answers = [P.rr_cname(name, target, 60)]
        if addrs:
            answers += [P.RR(target, r.rtype, r.rclass, min(r.ttl, 300), r.rdata) for r in addrs]
        elif qt == P.A and fallback:
            answers.append(P.rr_a(target, fallback, 60))
        elif qt == P.A:
            return None                                     # cannot enforce: pass the query through unchanged
        return P.build(P.make_response(q, P.NOERROR, answers))

    # ---------------------------------------------------------------- forwarding
    def _forward_cached(self, data: bytes, q: P.Message, via_tcp: bool) -> Optional[bytes]:
        question = q.questions[0]
        key = (P.normalize(question.name), question.qtype, question.qclass)
        hit = self.cache.get(key)
        if hit is not None:
            self.stats["cache_hits"] += 1
            return data[:2] + hit[2:]                       # patch the transaction id
        resp = self._forward(data, via_tcp)
        if resp:
            try:
                m = P.parse(resp)
                if not m.tc and m.rcode in (P.NOERROR, P.NXDOMAIN):
                    ttl = P.min_ttl(m, 30) if m.answers else 30
                    self.cache.put(key, resp, max(5, min(ttl, 300)))
            except P.DNSError:
                pass
        return resp

    def _forward(self, data: bytes, via_tcp: bool) -> Optional[bytes]:
        self.stats["forwarded"] += 1
        last: Optional[Exception] = None
        for up in self.upstreams() or ["1.1.1.1"]:
            try:
                return self._tcp_query(up, data) if via_tcp else self._udp_query(up, data)
            except (OSError, struct.error) as e:
                last = e
                if via_tcp:                                   # TCP to the upstream failed: a UDP answer beats no answer
                    try:
                        return self._udp_query(up, data)
                    except OSError as e2:
                        last = e2
        log.warning("all upstream resolvers failed: %s", last)
        return None

    @staticmethod
    def split_upstream(up: str) -> Tuple[str, int]:
        """'1.1.1.1' | '1.1.1.1:5353' | '2606:4700::1111' | '[::1]:5353'"""
        if up.startswith("["):
            host, _, rest = up[1:].partition("]")
            return host, int(rest[1:]) if rest.startswith(":") else 53
        if up.count(":") == 1:
            host, port = up.split(":")
            return host, int(port)
        return up, 53

    def _udp_query(self, upstream: str, data: bytes) -> bytes:
        host, port = self.split_upstream(upstream)
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(data, (host, port))
            while True:
                resp, _ = s.recvfrom(65535)
                if resp[:2] == data[:2]:
                    return resp

    def _tcp_query(self, upstream: str, data: bytes) -> bytes:
        host, port = self.split_upstream(upstream)
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect((host, port))
            s.sendall(struct.pack("!H", len(data)) + data)
            ln = struct.unpack("!H", self._recv_exact(s, 2))[0]
            return self._recv_exact(s, ln)

    @staticmethod
    def _recv_exact(s: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise OSError("connection closed")
            buf += chunk
        return buf

    # ---------------------------------------------------------------- servers
    def start(self) -> None:
        self._running = True
        hosts = [self.listen]
        if self.listen == "127.0.0.1":
            hosts.append("::1")                              # IPv6 loopback listener (IPv6 handling, report M3)
        for i, host in enumerate(hosts):
            try:
                self._start_udp(host)
                self._start_tcp(host)
            except OSError as e:
                if i == 0:
                    self.stop()
                    raise
                log.info("IPv6 listener not started: %s", e)

    def _start_udp(self, host: str) -> None:
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            s.bind((host, self.port))
        except OSError:
            s.close()
            raise
        s.settimeout(0.5)
        self._socks.append(s)
        if self.port == 0:
            self.port = s.getsockname()[1]
        t = threading.Thread(target=self._udp_loop, args=(s,), name=f"dns-udp-{host}", daemon=True)
        t.start()
        self._threads.append(t)

    def _udp_loop(self, s: socket.socket) -> None:
        while self._running:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self._pool.submit(self._udp_reply, s, data, addr)

    def _udp_reply(self, s: socket.socket, data: bytes, addr) -> None:
        resp = self.handle(data, False)
        if resp is not None:
            try:
                s.sendto(resp, addr)
            except OSError:
                pass

    def _start_tcp(self, host: str) -> None:
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(5)
                try:
                    while True:
                        hdr = proxy._recv_exact(self.request, 2)
                        data = proxy._recv_exact(self.request, struct.unpack("!H", hdr)[0])
                        resp = proxy.handle(data, True)
                        if resp is None:
                            return
                        self.request.sendall(struct.pack("!H", len(resp)) + resp)
                except (OSError, struct.error):
                    return

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

        srv = Server((host, self.port), Handler)
        self._tcp.append(srv)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, name=f"dns-tcp-{host}", daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self) -> None:
        self._running = False
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        for srv in self._tcp:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self._socks.clear()
        self._tcp.clear()
        self._pool.shutdown(wait=False, cancel_futures=True)

    def healthy(self) -> bool:
        """Self-test used by the watchdog: ask ourselves for a name that is always answered locally."""
        try:
            q = P.make_query("health.openguard.invalid", P.A, id_=0x0A0A)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1.5)
                s.sendto(q, ("127.0.0.1", self.port))
                resp, _ = s.recvfrom(4096)
            return resp[:2] == q[:2]
        except OSError:
            return False
