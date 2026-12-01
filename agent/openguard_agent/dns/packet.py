"""Minimal DNS wire-format codec (RFC 1035) - enough for a filtering proxy, written by hand so the packet
flow in report M1 is fully understood.  Supports name compression on parse, A/AAAA/CNAME/other rdata (opaque)."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SVCB, HTTPS, OPT, ANY = 1, 2, 5, 6, 12, 15, 16, 28, 64, 65, 41, 255
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5
IN = 1

TYPE_NAMES = {A: "A", NS: "NS", CNAME: "CNAME", SOA: "SOA", PTR: "PTR", MX: "MX", TXT: "TXT", AAAA: "AAAA",
              SVCB: "SVCB", HTTPS: "HTTPS", OPT: "OPT", ANY: "ANY"}


class DNSError(ValueError):
    pass


@dataclass
class Question:
    name: str
    qtype: int
    qclass: int = IN


@dataclass
class RR:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes                  # raw rdata (names inside are NOT re-compressed; only A/AAAA/CNAME are interpreted)
    target: str = ""              # decoded CNAME target when rtype == CNAME


@dataclass
class Message:
    id: int = 0
    qr: bool = False
    opcode: int = 0
    aa: bool = False
    tc: bool = False
    rd: bool = True
    ra: bool = False
    rcode: int = 0
    questions: List[Question] = field(default_factory=list)
    answers: List[RR] = field(default_factory=list)
    authority: List[RR] = field(default_factory=list)
    additional: List[RR] = field(default_factory=list)


def normalize(name: str) -> str:
    return name.strip().lower().rstrip(".")


def decode_name(data: bytes, off: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    end = off
    hops = 0
    while True:
        if off >= len(data):
            raise DNSError("name runs past end of packet")
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:                      # compression pointer
            if off + 1 >= len(data):
                raise DNSError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            hops += 1
            if hops > 32 or ptr >= len(data):
                raise DNSError("bad compression pointer")
            off = ptr
            continue
        if ln & 0xC0:
            raise DNSError("unsupported label type")
        off += 1
        if off + ln > len(data):
            raise DNSError("label runs past end of packet")
        labels.append(data[off:off + ln].decode("ascii", "replace").lower())
        off += ln
        if sum(len(x) + 1 for x in labels) > 255:
            raise DNSError("name too long")
    return ".".join(labels), (end if jumped else off)


def encode_name(name: str) -> bytes:
    name = normalize(name)
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise DNSError(f"bad label {label!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _parse_rr(data: bytes, off: int) -> Tuple[RR, int]:
    name, off = decode_name(data, off)
    if off + 10 > len(data):
        raise DNSError("truncated RR header")
    rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", data, off)
    off += 10
    if off + rdlen > len(data):
        raise DNSError("truncated rdata")
    rdata = data[off:off + rdlen]
    target = ""
    if rtype == CNAME:
        target, _ = decode_name(data, off)
    return RR(name, rtype, rclass, ttl, rdata, target), off + rdlen


def parse(data: bytes) -> Message:
    if len(data) < 12:
        raise DNSError("packet shorter than header")
    id_, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data, 0)
    m = Message(id=id_, qr=bool(flags & 0x8000), opcode=(flags >> 11) & 0xF, aa=bool(flags & 0x400),
                tc=bool(flags & 0x200), rd=bool(flags & 0x100), ra=bool(flags & 0x80), rcode=flags & 0xF)
    off = 12
    if qd > 32 or an > 512 or ns > 512 or ar > 512:
        raise DNSError("implausible section counts")
    for _ in range(qd):
        name, off = decode_name(data, off)
        if off + 4 > len(data):
            raise DNSError("truncated question")
        qtype, qclass = struct.unpack_from("!HH", data, off)
        off += 4
        m.questions.append(Question(name, qtype, qclass))
    for section, count in ((m.answers, an), (m.authority, ns), (m.additional, ar)):
        for _ in range(count):
            rr, off = _parse_rr(data, off)
            section.append(rr)
    return m


def _build_rr(rr: RR) -> bytes:
    rdata = rr.rdata
    if rr.rtype == CNAME and rr.target:
        rdata = encode_name(rr.target)
    return encode_name(rr.name) + struct.pack("!HHIH", rr.rtype, rr.rclass, rr.ttl, len(rdata)) + rdata


def build(m: Message) -> bytes:
    flags = ((0x8000 if m.qr else 0) | ((m.opcode & 0xF) << 11) | (0x400 if m.aa else 0) | (0x200 if m.tc else 0)
             | (0x100 if m.rd else 0) | (0x80 if m.ra else 0) | (m.rcode & 0xF))
    out = bytearray(struct.pack("!HHHHHH", m.id, flags, len(m.questions), len(m.answers), len(m.authority), len(m.additional)))
    for q in m.questions:
        out += encode_name(q.name) + struct.pack("!HH", q.qtype, q.qclass)
    for section in (m.answers, m.authority, m.additional):
        for rr in section:
            out += _build_rr(rr)
    return bytes(out)


# ---- helpers ----------------------------------------------------------------------------------------
def rr_a(name: str, ip: str, ttl: int = 30) -> RR:
    return RR(normalize(name), A, IN, ttl, socket.inet_pton(socket.AF_INET, ip))


def rr_aaaa(name: str, ip: str, ttl: int = 30) -> RR:
    return RR(normalize(name), AAAA, IN, ttl, socket.inet_pton(socket.AF_INET6, ip))


def rr_cname(name: str, target: str, ttl: int = 30) -> RR:
    return RR(normalize(name), CNAME, IN, ttl, b"", normalize(target))


def rr_ip(rr: RR) -> Optional[str]:
    if rr.rtype == A and len(rr.rdata) == 4:
        return socket.inet_ntop(socket.AF_INET, rr.rdata)
    if rr.rtype == AAAA and len(rr.rdata) == 16:
        return socket.inet_ntop(socket.AF_INET6, rr.rdata)
    return None


def make_query(name: str, qtype: int = A, id_: int = 0x1234, rd: bool = True) -> bytes:
    return build(Message(id=id_, rd=rd, questions=[Question(normalize(name), qtype)]))


def make_response(query: Message, rcode: int = NOERROR, answers: Optional[List[RR]] = None) -> Message:
    return Message(id=query.id, qr=True, opcode=query.opcode, rd=query.rd, ra=True, rcode=rcode,
                   questions=list(query.questions), answers=list(answers or []))


def min_ttl(m: Message, default: int = 30) -> int:
    ttls = [rr.ttl for rr in m.answers + m.authority if rr.rtype != OPT]
    return min(ttls) if ttls else default
