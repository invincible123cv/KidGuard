"""Block DNS-over-HTTPS / DNS-over-TLS bootstrap (report M3).

* Names listed in data/doh_endpoints.txt get NXDOMAIN, so an application cannot discover a public encrypted resolver
  through the system resolver.
* ``use-application-dns.net`` (Firefox canary domain) gets NXDOMAIN: Firefox then keeps using the system DNS.
Limits (documented honestly): a browser with a hard-coded IP, a VPN or DoH-by-IP is not stopped by DNS filtering.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Set

from .blocklist import load_domain_file, parents

CANARY_DOMAINS = {"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}   # Firefox canary + iCloud Private Relay


class DohBlocker:
    def __init__(self, endpoints: Iterable[str] = ()) -> None:
        self.endpoints: Set[str] = {e.lower().rstrip(".") for e in endpoints} | CANARY_DOMAINS

    @classmethod
    def from_file(cls, path: Path) -> "DohBlocker":
        return cls(load_domain_file(path))

    def is_doh(self, name: str) -> bool:
        return any(p in self.endpoints for p in parents(name.lower().rstrip(".")))
