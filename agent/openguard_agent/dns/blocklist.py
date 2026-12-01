"""Domain decisions: exempt list -> domain rules -> categories -> default allow (docs/protocol.md section 1).

Matching is on whole labels: blocking ``example.com`` blocks ``example.com`` and ``a.b.example.com`` but
NOT ``notexample.com``.  The exempt list is consulted first and lives outside the blocking path.
"""
from __future__ import annotations

import csv
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, Optional, Set, Tuple

from ..policy import CATEGORIES, Policy, normalize_domain

CATEGORY_LABELS = {
    "education": "learning websites", "entertainment": "videos and music", "social": "social media",
    "games": "games", "age_inappropriate": "websites that are not for your age", "uncategorised": "other websites",
}


@dataclass(frozen=True)
class DomainDecision:
    action: str            # allow | block | exempt
    source: str            # exempt | rule | category | default
    matched: str = ""      # the rule/category domain that matched
    category: str = ""
    rule_reason: str = ""

    @property
    def blocked(self) -> bool:
        return self.action == "block"


def parents(name: str) -> Iterator[str]:
    """name, then each parent domain: a.b.c -> a.b.c, b.c, c"""
    labels = name.split(".")
    for i in range(len(labels)):
        yield ".".join(labels[i:])


def load_domain_file(path: Path) -> Set[str]:
    out: Set[str] = set()
    if not Path(path).exists():
        return out
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(normalize_domain(line))
    return out


def load_categories(path: Path) -> Dict[str, str]:
    cats: Dict[str, str] = {}
    if not Path(path).exists():
        return cats
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.reader(l for l in f if l.strip() and not l.lstrip().startswith("#")):
            if len(row) < 2:
                continue
            dom, cat = normalize_domain(row[0]), row[1].strip().lower()
            if cat in CATEGORIES and dom:
                cats[dom] = cat
    return cats


class Blocklist:
    def __init__(self, categories: Dict[str, str], builtin_exempt: Iterable[str] = ()) -> None:
        self._categories = dict(categories)
        self._builtin_exempt: Set[str] = {normalize_domain(d) for d in builtin_exempt}
        self._extra_exempt: Set[str] = set()
        self._exempt: Set[str] = set(self._builtin_exempt)
        self._rules: Dict[str, Tuple[str, str]] = {}
        self._cat_actions: Dict[str, str] = {c: "allow" for c in CATEGORIES}
        self._lock = threading.RLock()
        self.policy_version = 0

    @classmethod
    def from_files(cls, data_dir: Path) -> "Blocklist":
        data_dir = Path(data_dir)
        return cls(load_categories(data_dir / "categories.csv"), load_domain_file(data_dir / "exempt_domains.txt"))

    # -- updates -----------------------------------------------------------------------------
    def add_exempt(self, domain: str) -> None:
        """Domains that must always work (e.g. the parent's server)."""
        d = normalize_domain(domain)
        if d:
            with self._lock:
                self._extra_exempt.add(d)
                self._exempt.add(d)

    def apply_policy(self, policy: Optional[Policy]) -> None:
        with self._lock:
            if policy is None:
                self._rules = {}
                self._cat_actions = {c: "allow" for c in CATEGORIES}
                self._exempt = self._builtin_exempt | self._extra_exempt
                return
            self._rules = {}
            for r in policy.domain_rules:
                prev = self._rules.get(r.domain)
                if prev is None or (r.action == "allow" and prev[0] == "block"):   # tie on the same domain: allow wins
                    self._rules[r.domain] = (r.action, r.reason)
            self._cat_actions = dict(policy.categories)
            self._exempt = self._builtin_exempt | self._extra_exempt | set(policy.exempt_domains)
            self.policy_version = policy.version

    # -- decision ---------------------------------------------------------------------------------
    def is_exempt(self, name: str) -> bool:
        with self._lock:
            return any(p in self._exempt for p in parents(name))

    def category_of(self, name: str) -> str:
        for p in parents(name):                      # longest suffix first
            c = self._categories.get(p)
            if c:
                return c
        return ""

    def decide(self, name: str) -> DomainDecision:
        name = normalize_domain(name)
        if not name:
            return DomainDecision("allow", "default")
        with self._lock:
            for p in parents(name):
                if p in self._exempt:
                    return DomainDecision("exempt", "exempt", p)
            for p in parents(name):                  # most specific rule wins (longest suffix first)
                r = self._rules.get(p)
                if r:
                    return DomainDecision(r[0], "rule", p, self.category_of(name), r[1])
            for p in parents(name):
                c = self._categories.get(p)
                if c:
                    return DomainDecision(self._cat_actions.get(c, "allow"), "category", p, c)
        return DomainDecision("allow", "default")

    def explain(self, d: DomainDecision, set_by: str = "") -> str:
        """Child-readable reason (never a silent failure - principle NT4)."""
        who = f" The rule was set by {set_by}." if set_by else ""
        if d.source == "rule":
            why = d.rule_reason or "your parent blocked this website"
            return f"{why[:1].upper() + why[1:]}.{who}"
        if d.source == "category":
            label = CATEGORY_LABELS.get(d.category, d.category)
            return f"This website is in the group \"{label}\", which is turned off for you.{who}"
        return "This website is not available right now."

    def __len__(self) -> int:
        return len(self._categories)
