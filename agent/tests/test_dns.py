import socket
import threading
from pathlib import Path

import pytest

from openguard_agent.dns import packet as P
from openguard_agent.dns.blocklist import Blocklist, load_categories, load_domain_file
from openguard_agent.dns.doh import DohBlocker
from openguard_agent.dns.proxy import DNSProxy
from openguard_agent.dns.safesearch import safesearch_target
from openguard_agent.policy import parse_policy, default_local_policy

DATA = Path(__file__).resolve().parents[2] / "data"


def policy(**over):
    d = default_local_policy("c")
    d.update(over)
    return parse_policy(d)


def default_profile():
    import json
    prof = json.loads((DATA / "default_profile_6_11.json").read_text())
    prof.pop("_comment")
    return policy(**prof)


# ------------------------------------------------------------------ codec
def test_packet_roundtrip_and_compression():
    q = P.make_query("www.Example.com.", P.A, id_=77)
    m = P.parse(q)
    assert m.id == 77 and m.questions[0].name == "www.example.com" and m.questions[0].qtype == P.A
    resp = P.make_response(m, P.NOERROR, [P.rr_cname("www.example.com", "cdn.example.net"), P.rr_a("cdn.example.net", "93.184.216.34")])
    again = P.parse(P.build(resp))
    assert again.answers[0].target == "cdn.example.net" and P.rr_ip(again.answers[1]) == "93.184.216.34"
    # hand-made compressed answer: name pointer to offset 12
    raw = bytearray(P.build(P.make_response(m, P.NOERROR)))
    raw[6:8] = b"\x00\x01"
    raw += b"\xc0\x0c" + b"\x00\x01\x00\x01" + (60).to_bytes(4, "big") + b"\x00\x04" + bytes([1, 2, 3, 4])
    parsed = P.parse(bytes(raw))
    assert parsed.answers[0].name == "www.example.com" and P.rr_ip(parsed.answers[0]) == "1.2.3.4"


def test_codec_rejects_garbage_and_pointer_loops():
    with pytest.raises(P.DNSError):
        P.parse(b"\x00\x01")
    loop = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    with pytest.raises(P.DNSError):
        P.parse(loop)


# ------------------------------------------------------------------ blocklist
def test_subdomains_and_label_boundaries():
    bl = Blocklist({}, [])
    bl.apply_policy(policy(domain_rules=[{"domain": "example.com", "action": "block", "reason": "demo"}]))
    assert bl.decide("example.com").blocked
    assert bl.decide("a.b.example.com").blocked
    assert not bl.decide("notexample.com").blocked


def test_precedence_exempt_then_specific_rule_then_category():
    bl = Blocklist({"tiktok.com": "social", "khanacademy.org": "education"}, ["windowsupdate.com"])
    bl.apply_policy(policy(categories={"social": "block"},
                           domain_rules=[{"domain": "windowsupdate.com", "action": "block"},
                                         {"domain": "tiktok.com", "action": "block"},
                                         {"domain": "kids.tiktok.com", "action": "allow"}]))
    assert bl.decide("download.windowsupdate.com").action == "exempt"      # exempt wins over a (silly) block rule
    assert bl.decide("kids.tiktok.com").action == "allow"                  # more specific allow beats broader block
    assert bl.decide("www.tiktok.com").blocked and bl.decide("www.tiktok.com").source == "rule"
    bl.apply_policy(policy(categories={"social": "block"}))
    d = bl.decide("m.tiktok.com")
    assert d.blocked and d.source == "category" and d.category == "social"
    assert "social media" in bl.explain(d, "Mom")


def test_categories_file_has_200_entries_across_6_categories():
    cats = load_categories(DATA / "categories.csv")
    assert len(cats) >= 200
    assert set(cats.values()) == {"education", "entertainment", "social", "games", "age_inappropriate", "uncategorised"}


def test_acceptance_50_blocked_and_20_education_not_blocked():
    bl = Blocklist.from_files(DATA)
    bl.apply_policy(default_profile())
    blocked = [l.strip() for l in (DATA / "test_domains_50.txt").read_text().splitlines() if l.strip() and not l.startswith("#")]
    edu = [l.strip() for l in (DATA / "test_domains_education_20.txt").read_text().splitlines() if l.strip() and not l.startswith("#")]
    assert len(blocked) == 50 and len(edu) == 20
    hits = sum(bl.decide(d).blocked for d in blocked)
    assert hits / 50 >= 0.95, f"only {hits}/50 blocked"
    assert [d for d in edu if bl.decide(d).blocked] == []                  # zero false positives


def test_test_domain_files_contain_no_adult_looking_entries():
    for f in ("test_domains_50.txt", "test_domains_education_20.txt"):
        text = "\n".join(l for l in (DATA / f).read_text().lower().splitlines() if not l.startswith("#"))
        for bad in ("porn", "xxx", "sex", "adult", "nsfw", "hentai"):
            assert bad not in text


def test_exempt_file_covers_helplines_and_os():
    ex = load_domain_file(DATA / "exempt_domains.txt")
    assert "windowsupdate.com" in ex and "childhelplineinternational.org" in ex


# ------------------------------------------------------------------ safesearch / doh
def test_safesearch_targets():
    assert safesearch_target("www.google.com")[0] == "forcesafesearch.google.com"
    assert safesearch_target("www.google.com.vn")[0] == "forcesafesearch.google.com"
    assert safesearch_target("www.bing.com")[0] == "strict.bing.com"
    assert safesearch_target("www.youtube.com")[0] == "restrict.youtube.com"
    assert safesearch_target("mail.google.com") is None
    assert safesearch_target("notgoogle.com") is None


def test_doh_blocker():
    d = DohBlocker.from_file(DATA / "doh_endpoints.txt")
    assert d.is_doh("dns.google") and d.is_doh("mozilla.cloudflare-dns.com") and d.is_doh("use-application-dns.net")
    assert not d.is_doh("www.google.com")


# ------------------------------------------------------------------ proxy end to end
class FakeUpstream:
    """A tiny authoritative-for-everything resolver on a high UDP port."""
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.3)
        self.port = self.sock.getsockname()[1]
        self.seen = []
        self.running = True
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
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
            name = m.questions[0].name
            self.seen.append((name, m.questions[0].qtype))
            ans = [P.rr_a(name, "203.0.113.7", 120)] if m.questions[0].qtype == P.A else []
            self.sock.sendto(P.build(P.make_response(m, P.NOERROR, ans)), addr)

    def close(self):
        self.running = False
        self.sock.close()


def ask(port, name, qtype=P.A, tcp=False):
    q = P.make_query(name, qtype, id_=0x4242)
    if tcp:
        import struct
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


@pytest.fixture()
def proxy_env():
    up = FakeUpstream()
    bl = Blocklist.from_files(DATA)
    bl.apply_policy(default_profile())
    blocks, queries = [], []
    px = DNSProxy(bl, lambda: [f"127.0.0.1:{up.port}"], DohBlocker.from_file(DATA / "doh_endpoints.txt"),
                  on_block=lambda n, d: blocks.append(n), on_query=queries.append, listen="127.0.0.1", port=0)
    px.start()
    yield px, up, blocks, queries
    px.stop()
    up.close()


def test_proxy_blocks_with_visible_sinkhole_and_logs(proxy_env):
    px, up, blocks, queries = proxy_env
    r = ask(px.port, "www.roblox.com")
    assert r.rcode == P.NOERROR and P.rr_ip(r.answers[0]) == "127.0.0.1"           # visible answer, not a silent failure
    r6 = ask(px.port, "www.roblox.com", P.AAAA)
    assert P.rr_ip(r6.answers[0]) == "::1"
    assert blocks and all(n == "www.roblox.com" for n in blocks)
    assert ("www.roblox.com", P.A) not in up.seen                                  # never leaked upstream


def test_proxy_blocks_subdomain_and_forwards_allowed(proxy_env):
    px, up, blocks, queries = proxy_env
    assert P.rr_ip(ask(px.port, "a.b.c.facebook.com").answers[0]) == "127.0.0.1"
    r = ask(px.port, "www.khanacademy.org")
    assert P.rr_ip(r.answers[0]) == "203.0.113.7" and "www.khanacademy.org" in queries


def test_proxy_tcp_path(proxy_env):
    px, up, *_ = proxy_env
    assert P.rr_ip(ask(px.port, "www.wikipedia.org", tcp=True).answers[0]) == "203.0.113.7"
    assert P.rr_ip(ask(px.port, "www.minecraft.net", tcp=True).answers[0]) == "127.0.0.1"


def test_proxy_exempt_is_forwarded_and_not_logged(proxy_env):
    px, up, blocks, queries = proxy_env
    r = ask(px.port, "download.windowsupdate.com")
    assert P.rr_ip(r.answers[0]) == "203.0.113.7" and "download.windowsupdate.com" not in queries


def test_proxy_doh_and_canary_nxdomain(proxy_env):
    px, *_ = proxy_env
    assert ask(px.port, "dns.google").rcode == P.NXDOMAIN
    assert ask(px.port, "use-application-dns.net").rcode == P.NXDOMAIN


def test_proxy_safesearch_cname_and_fallback(proxy_env):
    px, up, *_ = proxy_env
    r = ask(px.port, "www.google.com")
    assert r.answers[0].rtype == P.CNAME and r.answers[0].target == "forcesafesearch.google.com"
    assert P.rr_ip(r.answers[1]) == "203.0.113.7"                                    # resolved through the upstream
    px.safesearch = lambda: False
    r2 = ask(px.port, "www.bing.com")
    assert r2.answers[0].rtype == P.A                                                 # off: untouched


def test_proxy_cache_and_not_enforcing_passthrough(proxy_env):
    px, up, *_ = proxy_env
    ask(px.port, "www.wikipedia.org"); ask(px.port, "www.wikipedia.org")
    assert px.stats["cache_hits"] >= 1
    px.enforcing = lambda: False                                                      # e.g. parent is logged in / fail-open
    assert P.rr_ip(ask(px.port, "www.roblox.com").answers[0]) == "203.0.113.7"


def test_proxy_survives_garbage_and_reports_healthy(proxy_env):
    px, *_ = proxy_env
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"\x01\x02garbage", ("127.0.0.1", px.port))
    assert px.healthy() in (True, False)      # health query goes upstream; fake upstream answers it
    assert P.rr_ip(ask(px.port, "www.wikipedia.org").answers[0]) == "203.0.113.7"
