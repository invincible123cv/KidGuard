#!/usr/bin/env python3
"""Merge an external domain list (one domain per line, or hosts-file format) into data/categories.csv under a chosen category.

    python tools/import_blocklist.py --input kids-safe-list.txt --category age_inappropriate

The shipped categories.csv contains ONLY well-known public sites and RFC 2606 '.example' placeholders - no adult-content domains
(using such domains in tests costs marks).  For a real deployment, download a curated list yourself and import it with this script;
keep that list out of the repository and out of your test sets.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

from _common import ROOT

CATS = ("education", "entertainment", "social", "games", "age_inappropriate", "uncategorised")
DOM = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", required=True)
    ap.add_argument("--category", required=True, choices=CATS)
    ap.add_argument("--csv", default=str(ROOT / "data" / "categories.csv"))
    a = ap.parse_args()
    csv_path = Path(a.csv)
    have = {l.split(",")[0] for l in csv_path.read_text().splitlines() if l and not l.startswith("#")}
    new = []
    for line in Path(a.input).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        d = parts[-1] if parts[0] in ("0.0.0.0", "127.0.0.1", "::1") else parts[0]
        d = d.lstrip("*.").rstrip(".")
        if DOM.match(d) and d not in have and d not in ("localhost", "local"):
            have.add(d); new.append(d)
    with open(csv_path, "a", encoding="utf-8") as f:
        f.writelines(f"{d},{a.category}\n" for d in new)
    print(f"added {len(new)} domains to {csv_path} as {a.category}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
