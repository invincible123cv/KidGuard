from datetime import date, datetime

import pytest

from openguard_server import policy_eval as pe
from openguard_server import schemas_core as sc
from openguard_server import timeutil
from openguard_server.services import aggregation as ag
from openguard_server.services import totp


# ------------------------------------------------------------------- TOTP ----
def test_totp_rfc6238_vector():
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    # RFC 6238 appendix B, SHA-1, T=59 -> 94287082 (8 digits)
    assert totp.hotp(base64.b32decode(secret), 59 // 30, digits=8) == "94287082"
    assert totp.totp_at(secret, 59) == "287082"


def test_totp_verify_window_and_garbage():
    s = totp.new_secret()
    t = 1_700_000_000
    code = totp.totp_at(s, t)
    assert totp.verify(s, code, now=t)
    assert totp.verify(s, code, now=t + 30)          # one step of skew
    assert not totp.verify(s, code, now=t + 120)
    assert not totp.verify(s, "abcdef", now=t)
    assert totp.provisioning_uri(s, "a@b.c").startswith("otpauth://totp/")


# ----------------------------------------------------------- domain decision --
CATS = {"tiktok.com": "social", "khanacademy.org": "education", "roblox.com": "games"}


def lookup(name):
    parts = name.split(".")
    for i in range(len(parts) - 1):
        c = ".".join(parts[i:])
        if c in CATS:
            return CATS[c]
    return None


POLICY = {"exempt_domains": ["school.example"], "categories": {"social": "block", "education": "allow", "games": "block"},
          "domain_rules": [{"domain": "roblox.com", "action": "allow"},
                           {"domain": "khanacademy.org", "action": "block"},
                           {"domain": "ok.khanacademy.org", "action": "allow"}]}


def test_domain_order_exempt_rules_category_default():
    d = lambda n: pe.decide_domain(POLICY, n, lookup, builtin_exempt=["windowsupdate.com"])
    assert d("download.windowsupdate.com") == ("allow", "exempt")
    assert d("a.b.school.example")[0] == "allow"
    assert d("www.tiktok.com") == ("block", "category:social")
    assert d("roblox.com") == ("allow", "domain_rule")          # rule beats category
    assert d("www.khanacademy.org") == ("block", "domain_rule")  # rule beats category
    assert d("ok.khanacademy.org")[0] == "allow"                 # most specific wins
    assert d("unknown.example.net") == ("allow", "default")
    assert d("notroblox.com")[1] == "default"                    # suffix must align on a dot


def test_domain_rule_tie_prefers_allow():
    pol = {"domain_rules": [{"domain": "x.com", "action": "block"}, {"domain": "x.com", "action": "allow"}]}
    assert pe.decide_domain(pol, "x.com", lambda n: None)[0] == "allow"


# ------------------------------------------------------- presets / form / diff
def test_schedule_presets():
    base = sc.builtin_default_editable()["schedule"]
    sn = pe.apply_preset(base, "school_nights")
    assert sn[0] == "0" * 32 + "1" * 8 + "0" * 8 and sn[5] == base[5]
    assert pe.apply_preset(base, "all") == ["1" * 48] * 7
    wk = pe.apply_preset(base, "weekend")
    assert wk[6][16:44] == "1" * 28 and wk[0] == base[0]
    with pytest.raises(ValueError):
        pe.apply_preset(base, "nope")
    assert pe.schedule_ranges("0" * 14 + "1" * 28 + "0" * 6) == "07:00-21:00"
    assert pe.schedule_ranges("0" * 48) == "blocked all day"


def make_form():
    f = {"weekday_minutes": ["90"], "weekend_minutes": ["150"], "app_count": ["2"],
         "app_name_0": ["Minecraft"], "app_sha_0": [""], "app_exe_0": ["Minecraft.exe, javaw.exe"],
         "app_action_0": ["block"], "app_group_0": ["games"], "app_reason_0": ["Weekends only"],
         "app_name_1": [""], "budgets": ["games=45"],
         "block_domains": ["example.com # demo\nbad.test"], "allow_domains": ["khanacademy.org"],
         "exempt_domains": ["school.example"], "offline_expiry_days": ["10"], "safesearch": ["1"]}
    for c in sc.CATEGORIES:
        f["cat_" + c] = ["block" if c == "social" else "allow"]
    for d in range(5):
        for i in range(14, 42):
            f[f"slot_{d}_{i}"] = ["1"]
    return f


def test_policy_form_parses_to_valid_policy():
    parsed = pe.parse_policy_form(make_form(), "Asia/Ho_Chi_Minh")
    pol = sc.PolicyEditable(**parsed)
    assert pol.quota.weekday_minutes == 90 and pol.safesearch and not pol.block_doh
    assert pol.app_rules[0].exe_names == ["minecraft.exe", "javaw.exe"]
    assert len(pol.app_rules) == 1                     # blank row dropped
    assert pol.schedule[0] == "0" * 14 + "1" * 28 + "0" * 6 and pol.schedule[6] == "0" * 48
    assert [r.domain for r in pol.domain_rules] == ["example.com", "bad.test", "khanacademy.org"]
    assert pol.domain_rules[0].reason == "demo"


@pytest.mark.parametrize("key,val", [("weekday_minutes", "abc"), ("weekday_minutes", "99999"),
                                     ("block_domains", "https://evil.example/x"), ("budgets", "games")])
def test_policy_form_rejects_bad_input(key, val):
    f = make_form(); f[key] = [val]
    with pytest.raises(ValueError):
        pe.parse_policy_form(f, "Asia/Ho_Chi_Minh")


def test_diff_policies_reports_human_readable_changes():
    old = sc.builtin_default_editable()
    new = sc.builtin_default_editable()
    new["quota"]["weekday_minutes"] = 60
    new["categories"]["games"] = "allow"
    new["domain_rules"] = [{"domain": "example.com", "action": "block", "reason": ""}]
    out = pe.diff_policies(old, new)
    assert "Weekday limit: 120 -> 60 min" in out
    assert "Category games: block -> allow" in out
    assert "Website rule added: example.com (block)" in out
    assert pe.diff_policies(old, old) == ["Saved without changes"]
    assert pe.diff_policies(None, new) == ["Rules created"]


# ----------------------------------------------------------------- reports ---
ROWS = [
    {"day": "2026-11-26", "type": "app_stop", "subject": "Minecraft", "count": 2, "seconds": 1800},
    {"day": "2026-11-27", "type": "app_stop", "subject": "Minecraft", "count": 1, "seconds": 600},
    {"day": "2026-11-27", "type": "app_stop", "subject": "Chrome", "count": 3, "seconds": 3000},
    {"day": "2026-11-27", "type": "domain_query", "subject": "wikipedia.org", "count": 9, "seconds": 0},
    {"day": "2026-11-27", "type": "domain_query", "subject": "khanacademy.org", "count": 4, "seconds": 0},
    {"day": "2026-11-27", "type": "blocked_domain", "subject": "tiktok.com", "count": 3, "seconds": 0},
    {"day": "2026-11-26", "type": "blocked_app", "subject": "Roblox", "count": 1, "seconds": 0},
]


def test_top_apps_domains_and_blocks():
    assert [a["name"] for a in ag.top_apps(ROWS)] == ["Chrome", "Minecraft"]
    assert ag.top_apps(ROWS)[1] == {"name": "Minecraft", "seconds": 2400, "sessions": 3}
    assert ag.top_domains(ROWS, 1) == [{"name": "wikipedia.org", "count": 9}]
    b = ag.block_summary(ROWS)
    assert (b["total"], b["apps"], b["domains"]) == (4, 1, 3) and b["top"][0]["name"] == "tiktok.com"


def test_usage_per_day_fill_and_weeks():
    per_day = ag.usage_per_day([{"day": "2026-11-27", "seconds": 3600}, {"day": "2026-11-27", "seconds": 600},
                                {"day": "2026-11-22", "seconds": 60}], date(2026, 11, 27), days=7)
    assert len(per_day) == 7 and per_day[-1] == {"day": "2026-11-27", "seconds": 4200}
    assert per_day[0]["day"] == "2026-11-21" and per_day[0]["seconds"] == 0
    weeks = ag.week_totals(per_day)
    assert sum(w["seconds"] for w in weeks) == 4260 and len(weeks) == 2


def test_format_duration_and_csv_injection_guard():
    assert ag.format_duration(3900) == "1 h 5 min" and ag.format_duration(120) == "2 min" and ag.format_duration(7200) == "2 h"
    csv_text = ag.rollups_to_csv([{"day": "d", "type": "app_stop", "subject": "=cmd|' /C calc'!A0", "count": 1, "seconds": 2}])
    assert "'=cmd" in csv_text


# --------------------------------------------------------------- retention ---
def test_retention_cutoff_and_local_day():
    now = datetime(2026, 11, 27, 12, 0, 0)
    assert timeutil.retention_cutoff(now, 90) == datetime(2026, 8, 29, 12, 0, 0)
    assert timeutil.retention_cutoff_day(now, 90) == "2026-08-29"
    with pytest.raises(ValueError):
        timeutil.retention_cutoff(now, 0)
    # 20:00 UTC on the 27th is already the 28th in Vietnam (UTC+7)
    assert timeutil.local_day(datetime(2026, 11, 27, 20, 0, 0), "Asia/Ho_Chi_Minh") == "2026-11-28"
    assert timeutil.local_day(datetime(2026, 11, 27, 20, 0, 0), "Bad/Zone") == "2026-11-27"
    assert timeutil.parse_iso("2026-11-27T09:00:00Z") == datetime(2026, 11, 27, 9, 0, 0)
    assert timeutil.parse_iso("2026-11-27T16:00:00+07:00") == datetime(2026, 11, 27, 9, 0, 0)
    assert timeutil.to_iso(datetime(2026, 11, 27, 9, 0, 0)) == "2026-11-27T09:00:00Z"
