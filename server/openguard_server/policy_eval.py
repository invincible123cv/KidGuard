"""Policy helpers (framework-free): domain decision order (protocol §1), schedule
presets, dashboard form parsing, and human-readable diffs for the audit/child log.
"""
from __future__ import annotations

from typing import Callable, Iterable, Mapping

from .schemas_core import CATEGORIES, normalize_host

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


# ------------------------------------------------------------ domain decision
def domain_matches(rule_domain: str, name: str) -> bool:
    """A rule for example.com matches example.com and every subdomain."""
    return name == rule_domain or name.endswith("." + rule_domain)


def decide_domain(policy: Mapping, name: str,
                  category_lookup: Callable[[str], str | None],
                  builtin_exempt: Iterable[str] = ()) -> tuple[str, str]:
    """Return (action, source) following the contract order:
    1 exempt, 2 domain_rules (longest wins; tie -> allow), 3 category, 4 default allow."""
    name = name.lower().strip(".")
    exempt = list(builtin_exempt) + list(policy.get("exempt_domains", []))
    if any(domain_matches(e, name) for e in exempt):
        return "allow", "exempt"
    matches = [r for r in policy.get("domain_rules", []) if domain_matches(r["domain"], name)]
    if matches:
        best = max(len(r["domain"]) for r in matches)
        top = [r for r in matches if len(r["domain"]) == best]
        if any(r["action"] == "allow" for r in top):
            return "allow", "domain_rule"
        return "block", "domain_rule"
    cat = category_lookup(name)
    if cat is not None:
        return policy.get("categories", {}).get(cat, "allow"), "category:" + cat
    return "allow", "default"


# ------------------------------------------------------------------- schedule
def apply_preset(schedule: list[str], preset: str) -> list[str]:
    """Return a new 7x48 schedule with a preset applied (rows not named are kept)."""
    rows = [list(r) for r in schedule]

    def fill(days, start, end):
        for d in days:
            rows[d] = ["0"] * 48
            for i in range(start, end):
                rows[d][i] = "1"

    if preset == "all":
        fill(range(7), 0, 48)
    elif preset == "school_nights":      # Mon-Fri 16:00-20:00
        fill(range(0, 5), 32, 40)
    elif preset == "weekend":            # Sat-Sun 08:00-22:00
        fill((5, 6), 16, 44)
    else:
        raise ValueError("unknown preset")
    return ["".join(r) for r in rows]


def schedule_allowed_slots(schedule: list[str]) -> int:
    return sum(row.count("1") for row in schedule)


def schedule_ranges(row: str) -> str:
    """'07:00-21:00, ...' summary of one day row."""
    out, start = [], None
    for i, ch in enumerate(row + "0"):
        if ch == "1" and start is None:
            start = i
        elif ch == "0" and start is not None:
            out.append(f"{start // 2:02d}:{(start % 2) * 30:02d}-{i // 2:02d}:{(i % 2) * 30:02d}")
            start = None
    return ", ".join(out) if out else "blocked all day"


# --------------------------------------------------------------- form parsing
def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in (text or "").replace("\r", "").split("\n") if ln.strip()]


def _first(fields: Mapping[str, list[str]], key: str, default: str = "") -> str:
    v = fields.get(key)
    return v[0] if v else default


def _int(fields, key, lo, hi) -> int:
    raw = _first(fields, key).strip()
    try:
        n = int(raw)
    except ValueError as exc:
        raise ValueError(f"{key.replace('_', ' ')} must be a whole number") from exc
    if not lo <= n <= hi:
        raise ValueError(f"{key.replace('_', ' ')} must be between {lo} and {hi}")
    return n


def parse_domain_lines(text: str, action: str) -> list[dict]:
    """Lines look like 'example.com' or 'example.com # reason'."""
    out = []
    for ln in _lines(text):
        dom, _, reason = ln.partition("#")
        out.append({"domain": normalize_host(dom), "action": action, "reason": reason.strip()[:120]})
    return out


def parse_policy_form(fields: Mapping[str, list[str]], timezone_name: str) -> dict:
    """Build a PolicyEditable-shaped dict from dashboard form fields. Raises ValueError."""
    schedule = []
    for d in range(7):
        schedule.append("".join("1" if _first(fields, f"slot_{d}_{i}") else "0" for i in range(48)))

    apps = []
    for k in range(int(_first(fields, "app_count", "0") or 0)):
        name = _first(fields, f"app_name_{k}").strip()
        if not name:
            continue  # blank name = remove / unused row
        apps.append({
            "name": name,
            "sha256": [x.strip() for x in _first(fields, f"app_sha_{k}").replace(";", ",").split(",") if x.strip()],
            "exe_names": [x.strip() for x in _first(fields, f"app_exe_{k}").replace(";", ",").split(",") if x.strip()],
            "action": _first(fields, f"app_action_{k}", "block"),
            "group": _first(fields, f"app_group_{k}").strip() or None,
            "reason": _first(fields, f"app_reason_{k}").strip(),
        })

    budgets = []
    for ln in _lines(_first(fields, "budgets")):
        grp, sep, mins = ln.partition("=")
        if not sep or not mins.strip().isdigit():
            raise ValueError("budgets must look like  games=45  (one per line)")
        budgets.append({"group": grp.strip(), "minutes": int(mins)})

    domain_rules = (parse_domain_lines(_first(fields, "block_domains"), "block")
                    + parse_domain_lines(_first(fields, "allow_domains"), "allow"))

    cats = {c: _first(fields, f"cat_{c}", "allow") for c in CATEGORIES}
    exempt = [normalize_host(x.split("#")[0]) for x in _lines(_first(fields, "exempt_domains"))]

    return {
        "timezone": timezone_name,
        "quota": {"weekday_minutes": _int(fields, "weekday_minutes", 0, 1440),
                  "weekend_minutes": _int(fields, "weekend_minutes", 0, 1440)},
        "schedule": schedule,
        "app_rules": apps,
        "app_budgets": budgets,
        "domain_rules": domain_rules,
        "categories": cats,
        "exempt_domains": exempt,
        "safesearch": bool(_first(fields, "safesearch")),
        "block_doh": bool(_first(fields, "block_doh")),
        "offline_expiry_days": _int(fields, "offline_expiry_days", 1, 60),
    }


def domain_rules_to_text(rules: list[dict], action: str) -> str:
    lines = []
    for r in rules:
        if r["action"] == action:
            lines.append(r["domain"] + (f" # {r['reason']}" if r.get("reason") else ""))
    return "\n".join(lines)


# ----------------------------------------------------------------------- diff
def diff_policies(old: Mapping | None, new: Mapping) -> list[str]:
    """Short, child-readable list of what changed between two editable policies."""
    if old is None:
        return ["Rules created"]
    out: list[str] = []
    for key, label in (("weekday_minutes", "Weekday limit"), ("weekend_minutes", "Weekend limit")):
        if old["quota"][key] != new["quota"][key]:
            out.append(f"{label}: {old['quota'][key]} -> {new['quota'][key]} min")
    if old["schedule"] != new["schedule"]:
        changed = sum(a != b for ro, rn in zip(old["schedule"], new["schedule"]) for a, b in zip(ro, rn))
        out.append(f"Allowed hours changed ({changed} half-hour slots)")

    def by(items, key):
        return {i[key]: i for i in items}

    oa, na = by(old["app_rules"], "name"), by(new["app_rules"], "name")
    for n in na.keys() - oa.keys():
        out.append(f"App rule added: {n} ({na[n]['action']})")
    for n in oa.keys() - na.keys():
        out.append(f"App rule removed: {n}")
    for n in na.keys() & oa.keys():
        if na[n] != oa[n]:
            out.append(f"App rule changed: {n}")
    if old["app_budgets"] != new["app_budgets"]:
        out.append("App time budgets changed")
    od, nd = by(old["domain_rules"], "domain"), by(new["domain_rules"], "domain")
    for d in nd.keys() - od.keys():
        out.append(f"Website rule added: {d} ({nd[d]['action']})")
    for d in od.keys() - nd.keys():
        out.append(f"Website rule removed: {d}")
    for d in nd.keys() & od.keys():
        if nd[d]["action"] != od[d]["action"]:
            out.append(f"Website rule changed: {d} ({od[d]['action']} -> {nd[d]['action']})")
    for c in CATEGORIES:
        if old["categories"].get(c) != new["categories"].get(c):
            out.append(f"Category {c}: {old['categories'].get(c)} -> {new['categories'].get(c)}")
    if sorted(old["exempt_domains"]) != sorted(new["exempt_domains"]):
        out.append("Always-allowed list changed")
    for key, label in (("safesearch", "Safe search"), ("block_doh", "Block private DNS")):
        if old[key] != new[key]:
            out.append(f"{label}: {'on' if new[key] else 'off'}")
    if old["offline_expiry_days"] != new["offline_expiry_days"]:
        out.append(f"Offline expiry: {old['offline_expiry_days']} -> {new['offline_expiry_days']} days")
    if old["timezone"] != new["timezone"]:
        out.append(f"Time zone: {old['timezone']} -> {new['timezone']}")
    return out or ["Saved without changes"]
