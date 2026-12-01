"""Forced SafeSearch via DNS answers (CNAME to the providers' enforcement hostnames).

The proxy answers a query for e.g. ``www.google.com`` with ``CNAME forcesafesearch.google.com`` plus the A/AAAA
records of that target, resolved through the upstream resolver (fallback addresses are used if resolution fails).
Browsers then talk to the SafeSearch endpoint with the right Host header - verify with ``nslookup www.google.com``.
"""
from __future__ import annotations

import re
from typing import Optional, Tuple

_GOOGLE = re.compile(r"^(www\.)?google\.(com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2,3})$")

# name -> (target hostname, fallback IPv4 or "")
_EXACT = {
    "www.bing.com": ("strict.bing.com", ""),
    "bing.com": ("strict.bing.com", ""),
    "duckduckgo.com": ("safe.duckduckgo.com", ""),
    "www.duckduckgo.com": ("safe.duckduckgo.com", ""),
    "pixabay.com": ("safesearch.pixabay.com", ""),
    "www.pixabay.com": ("safesearch.pixabay.com", ""),
    # YouTube: restrict.youtube.com = "Strict" Restricted Mode, restrictmoderate.youtube.com = "Moderate"
    "www.youtube.com": ("restrict.youtube.com", "216.239.38.120"),
    "m.youtube.com": ("restrict.youtube.com", "216.239.38.120"),
    "youtubei.googleapis.com": ("restrict.youtube.com", "216.239.38.120"),
    "youtube.googleapis.com": ("restrict.youtube.com", "216.239.38.120"),
    "www.youtube-nocookie.com": ("restrict.youtube.com", "216.239.38.120"),
}
GOOGLE_TARGET = ("forcesafesearch.google.com", "216.239.38.120")


def safesearch_target(name: str) -> Optional[Tuple[str, str]]:
    name = name.lower().rstrip(".")
    if name in _EXACT:
        return _EXACT[name]
    if _GOOGLE.match(name):
        return GOOGLE_TARGET
    return None
