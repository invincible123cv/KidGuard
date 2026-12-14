"""Render every dashboard template with fake data (needs only jinja2, so it runs without FastAPI).
Checks: templates compile, user text is escaped, and the CSP rules hold (no inline style/handlers)."""
import datetime
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

jinja2 = pytest.importorskip("jinja2")

from openguard_server import filters
from openguard_server.policy_eval import DAYS
from openguard_server.schemas_core import CATEGORIES, builtin_default_editable

TEMPLATES = Path(__file__).resolve().parents[2] / "dashboard" / "templates"
NOW = datetime.datetime(2026, 11, 27, 9, 0, 0)
XSS = "<script>alert(1)</script>"


def env():
    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=jinja2.select_autoescape(["html"]))
    filters.install(e)
    return e


def contexts():
    child = NS(id="c1", name="Kid " + XSS, age=9)
    pd = [{"day": f"2026-11-{20 + i:02d}", "seconds": 600 * i} for i in range(8)]
    report = {"per_day": pd, "weeks": [{"week": "2026-W48", "seconds": 5000, "avg_seconds": 700, "days": 7}],
              "top_apps": [{"name": "Minecraft " + XSS, "seconds": 900, "sessions": 2}],
              "top_domains": [{"name": "wikipedia.org", "count": 3}],
              "blocks": {"total": 4, "apps": 1, "domains": 3, "per_day": {}, "top": [{"name": "tiktok.com", "kind": "blocked_domain", "count": 3}]},
              "today_seconds": 3600, "total_seconds": 9000}
    req = NS(id="r1", kind="more_time", subject="", requested_seconds=900, status="pending", created_at=NOW,
             decided_at=None, decided_by=None, reply=XSS)
    dev = NS(id="d1", hostname="PC-01", os="Win 11", agent_version="1.0.0", last_state="ok", clock_suspect=True,
             last_used_seconds=100, last_remaining_seconds=200, last_seen_at=NOW, last_policy_version=1)
    p = dict(builtin_default_editable(), version=2, child_id="c1", issued_at="x", set_by="Mom")
    blank = {"name": "", "sha256": [], "exe_names": [], "action": "block", "group": None, "reason": ""}
    return {
        "login.html": dict(error="bad", allow_registration=True), "register.html": dict(error=None),
        "recorded.html": {}, "error.html": dict(status=404, detail="nope"),
        "admin.html": dict(stats=dict(parents=1, children=1, devices=1)),
        "account.html": dict(setup=dict(secret="ABC", uri="otpauth://x"), error=None),
        "dashboard.html": dict(cards=[dict(child=child, devices=[dev], pending=2, used=100)]),
        "pairing.html": dict(child=child, code="ABCD2345", expires=NOW, pin="sha256:aa", server_url="https://<srv>:8443", is_local=False,
                               connect_code="OGK1-abc"),
        "child.html": dict(child=child, devices=[dev], pending=[req], policy=p, report=report,
                           latency=[dict(issued_at=NOW, cmd="lock", minutes=None, sent_after=1, acked_after=2)]),
        "requests.html": dict(child=child, requests=[req]),
        "audit.html": dict(child=child, rows=[dict(ts=NOW, by="Mom", summary="Weekday limit: 120 -> 90 min", ip="1.2.3.4")]),
        "reports.html": dict(child=child, r=report, requests=[req], days=14),
        "child_home.html": dict(child=child, r=report, remaining=600, log=[dict(ts=NOW, by="Mom", summary="x")],
                                preview=True, today_blocks=1),
        "policy.html": dict(child=child, p=p, error="oops", days=DAYS, categories=CATEGORIES, app_rows=[blank] * 3,
                            app_count=3, block_text="a.com", allow_text="", exempt_text="", budget_text="games=45", ranges=[]),
        "partials/request_row.html": dict(r=req), "partials/flash.html": dict(),
    }


@pytest.mark.parametrize("name", sorted(contexts()))
def test_template_renders_safely(name):
    acct = NS(role="parent", display_name="Mom " + XSS, totp_enabled=False)
    html = env().get_template(name).render(account=acct, csrf_token="tok", flash="Saved.", **contexts()[name])
    assert XSS not in html                                   # autoescape
    assert "style=" not in html                              # CSP: style-src 'self'
    for handler in (" onclick=", " onchange=", " onsubmit=", " onload="):
        assert handler not in html
    assert "http://" not in html and "://" not in html.replace("https://unpkg.com", "").replace("otpauth://x", "").replace("https://&lt;", "")


def test_forms_carry_csrf_tokens():
    e, ctx = env(), contexts()
    acct = NS(role="parent", display_name="Mom", totp_enabled=False)
    for name in ("dashboard.html", "child.html", "policy.html", "pairing.html"):
        html = e.get_template(name).render(account=acct, csrf_token="tok123", flash=None, **ctx[name])
        assert html.count('method="post"') <= html.count('name="csrf_token"'), name


def test_schedule_grid_has_7x48_checkboxes():
    ctx = contexts()["policy.html"]
    acct = NS(role="parent", display_name="Mom", totp_enabled=False)
    html = env().get_template("policy.html").render(account=acct, csrf_token="t", flash=None, **ctx)
    assert html.count('type="checkbox" name="slot_') == 7 * 48


# ---------------------------------------------------------------- Vietnamese UI: filters, shells, partials
def render(name, role="parent", **extra):
    acct = NS(role=role, display_name="Mẹ", totp_enabled=False, child_id="c1")
    ctx = dict(contexts()[name], **extra)
    return env().get_template(name).render(account=acct, csrf_token="tok", flash=None, **ctx)


def test_vietnamese_duration_filter():
    f = filters.fmt_dur
    assert (f(0), f(None), f(59), f(900), f(3600), f(6300), f(11700), f(7200)) == ("0p", "0p", "0p", "15p", "1g", "1g 45p", "3g 15p", "2g")
    assert f(3 * 3600 + 5 * 60) == "3g 05p"


def test_day_filters_and_initials():
    assert filters.weekday_vi("2026-11-23") == "T2" and filters.weekday_vi("2026-11-29") == "CN"
    assert filters.is_weekend("2026-11-28") and not filters.is_weekend("2026-11-27")
    assert filters.day_short("2026-11-28") == "28/11"
    assert filters.initials("Nguyễn Văn An") == "NA" and filters.initials("An") == "AN" and filters.initials("") == "?"
    assert filters.fmt_dt(NOW) == "27/11/2026 09:00 (UTC)"


def test_every_page_is_vietnamese_html():
    for name in contexts():
        if name.startswith("partials/"):
            continue
        assert '<html lang="vi">' in render(name), name


def test_parent_shell_has_sidebar_with_active_item_and_badge():
    html = render("child.html", pending_count=3)
    assert 'class="sidebar"' in html and html.count('aria-current="page"') == 1
    assert 'href="/children/c1" aria-current="page"' in html or 'href="/children/c1"\n' in html
    assert 'class="badge-count"' in html and ">3<" in html
    assert 'class="badge-count"' not in render("child.html", pending_count=0)
    assert "Bé Kid &lt;script&gt;" in html                      # child name escaped in the profile chip


def test_policy_and_reports_mark_their_own_nav_item():
    for name, label in (("policy.html", "Ứng dụng &amp; Khung giờ"), ("reports.html", "Báo cáo"), ("requests.html", "Yêu cầu")):
        html = render(name)
        current = html.split('aria-current="page"')[0].rsplit("<a ", 1)[1] + html.split('aria-current="page"')[1].split("</a>")[0]
        assert label in current, name


def test_child_role_and_parent_preview_get_the_child_shell_not_the_sidebar():
    for html in (render("child_home.html", role="child_view"), render("child_home.html", role="parent"),
                 render("policy.html", role="child_view"), render("audit.html", role="child_view")):
        assert 'class="kidbar"' in html and 'class="sidebar"' not in html


def test_plain_shell_for_family_admin_login():
    assert 'class="topbar"' in render("dashboard.html") and 'class="sidebar"' not in render("dashboard.html")
    assert 'class="topbar"' in render("admin.html", role="admin")
    assert 'class="topbar"' in render("login.html", role="parent")


def test_login_and_register_keep_field_names_and_are_translated():
    login, reg = render("login.html"), render("register.html")
    for field in ('name="login"', 'name="password"', 'name="totp"'):
        assert field in login
    for field in ('name="display_name"', 'name="email"', 'name="password"'):
        assert field in reg
    assert "Đăng nhập" in login and "Tạo tài khoản" in reg and "Log in" not in login and "Create" not in reg


def test_partials_render_without_inline_styles():
    tpl = env().from_string(
        '{% from "partials/stat_card.html" import stat_card %}{% from "partials/ring.html" import ring %}'
        '{% from "partials/bars.html" import week_bars %}{% from "partials/row_item.html" import row_item %}'
        '{% from "partials/segmented.html" import segmented %}{% from "partials/switch.html" import switch %}'
        '{% from "partials/dialog.html" import dialog %}'
        '{{ stat_card("Hôm nay", "1g 45p", "2g", 88, icon="clock", href="/x", link_text="Xem") }}'
        '{{ ring(0.25, "15p", "Còn lại") }}{{ week_bars(days) }}'
        '<ul>{{ row_item("Máy tính", "06:00-21:00", "computer", "study", "Đang mở", "is-open") }}</ul>'
        '{{ segmented("cat_games", "block", "Game", [("block", "Chặn", "block"), ("allow", "Cho phép", "allow")]) }}'
        '{{ switch("safesearch", "safesearch", True, "SafeSearch") }}'
        '{% call dialog("ask", "Xin thêm giờ") %}<p>nội dung</p>{% endcall %}')
    days = [{"day": f"2026-11-{23 + i}", "seconds": 600 * (i + 1)} for i in range(7)]
    html = tpl.render(days=days)
    assert "style=" not in html and "://" not in html
    assert 'stroke-dasharray="81.7 326.73"' in html                       # 25% of the ring
    assert html.count('class="bar weekend"') == 2 and ">T7<" in html and ">CN<" in html
    assert 'name="cat_games" value="block" checked' in html and 'name="cat_games" value="allow"' in html
    assert 'name="safesearch" value="1" checked' in html and 'aria-labelledby="ask-title"' in html
    assert 'value="88"' in html and 'status-pill is-open' in html


def test_icon_sprite_defines_every_icon_used_in_templates():
    import re
    sprite = (TEMPLATES / "partials" / "icons.html").read_text(encoding="utf-8")
    defined = set(re.findall(r'<symbol id="i-([a-z0-9-]+)"', sprite))
    used = set()
    for f in TEMPLATES.rglob("*.html"):
        if f.name == "icons.html":          # its own comment shows a usage example
            continue
        used |= set(re.findall(r'href="#i-([a-z0-9-]+)"', f.read_text(encoding="utf-8")))
    assert used and used <= defined, used - defined


def test_overview_shows_derived_numbers_and_degrades_without_them():
    ov = {"quota_today_minutes": 120, "status": "Đang mở", "status_class": "is-open", "ranges": ["06:00-21:00"],
          "groups": [{"label": "Game", "tone": "game", "icon": "game", "limit_minutes": 60, "limit_seconds": 3600, "used_seconds": 2700,
                      "left_seconds": 900, "status": "Còn 15p", "status_class": "is-low"}]}
    html = render("child.html", ov=ov)
    for needle in ("1g", "/ 2g", "Game còn lại hôm nay", "06:00-21:00", "Còn 15p", "Tối đa 60 phút/ngày", "Xem yêu cầu"):
        assert needle in html, needle
    plain = render("child.html")                       # no overview numbers: still renders, no limit shown
    assert "Chưa có quy tắc nào." in plain and "stat-limit" not in plain


def test_child_page_has_all_three_views_and_all_forms_keep_their_fields():
    html = render("child.html")
    for view in ('data-view="overview"', 'data-view="remote"', 'data-view="profile"'):
        assert view in html
    for needle in ('name="cmd" value="lock"', 'name="cmd" value="add_minutes"', 'name="minutes" value="45"', 'name="cmd" value="pause"',
                   'name="cmd" value="resume"', 'action="/devices/d1/revoke"', "data-confirm=", 'action="/children/c1/pairing"',
                   'action="/children/c1/child-login"', 'name="login"', 'action="/children/c1/delete-data"', 'name="confirm"',
                   'action="/children/c1/policy/default-profile"', 'href="/children/c1/as-child"', 'href="/children/c1/audit"',
                   'hx-post="/children/c1/commands"', 'hx-target="#flash"'):
        assert needle in html, needle


def test_policy_is_one_form_with_every_original_field():
    html = render("policy.html")
    body = html.split('id="main"', 1)[1]                                  # (the sidebar has its own logout form)
    assert body.count('<form method="post" action="/children/c1/policy">') == 1 and body.count("<form") == 1
    for needle in ('name="weekday_minutes"', 'name="weekend_minutes"', 'name="cat_education" value="block"', 'name="cat_education" value="allow"',
                   'name="cat_uncategorised"', 'name="safesearch" value="1"', 'name="block_doh" value="1"', 'name="block_domains"',
                   'name="allow_domains"', 'name="exempt_domains"', 'name="budgets"', 'name="app_count"', 'name="app_name_0"',
                   'name="app_sha_2"', 'name="app_exe_1"', 'name="app_action_0"', 'name="app_group_0"', 'name="app_reason_0"',
                   'name="offline_expiry_days"', 'data-preset="school_nights"', 'formaction="/children/c1/policy/preset"',
                   'formaction="/children/c1/policy/default-profile"', "data-schedule-grid", 'name="csrf_token"'):
        assert needle in html, needle
    assert "<select name=\"cat_" not in html and 'data-view="apps"' in html and 'data-view="web"' in html
    assert "Lưu quy tắc" in html and "Lưu quy tắc" not in render("policy.html", role="child_view")


def test_request_row_keeps_decision_form_and_htmx_attributes():
    html = render("partials/request_row.html")
    for needle in ('id="req-r1"', 'action="/requests/r1/decision"', 'hx-post="/requests/r1/decision"', 'hx-target="#req-r1"', 'hx-swap="outerHTML"',
                   'name="reply"', 'name="minutes"', 'name="decision" value="approve"', 'name="decision" value="deny"', "Duyệt", "Từ chối"):
        assert needle in html, needle
    assert "name=\"decision\"" not in render("partials/request_row.html", role="child_view")      # a child gets no dead buttons
    done = env().get_template("partials/request_row.html").render(
        account=NS(role="parent"), csrf_token="t", r=NS(id="r2", kind="domain", subject="a.com", requested_seconds=0, status="approved",
                                                      created_at=NOW, decided_by="Mẹ", decided_at=NOW, reply="Ok"))
    assert "Đã duyệt" in done and "Xin mở chặn" in done and "Ok" in done and "<form" not in done


def test_reports_and_child_pages_are_translated_and_keep_hooks():
    rep = render("reports.html", group_share=[{"label": "Game", "tone": "game", "pct": 60, "seconds": 5}], app_groups={"minecraft": "games"})
    for needle in ("Top ứng dụng", "Phân bổ theo nhóm", "60%", "Tải CSV", 'href="/children/c1/export.csv"', "Dữ liệu tự xóa sau 90 ngày", "?days=7"):
        assert needle in rep, needle
    assert "Phân bổ theo nhóm" not in render("reports.html")                     # hidden when no app has a group
    kid = render("child_home.html", role="child_view")
    for needle in ("Xin chào, Kid", "Thời gian dùng máy hôm nay", "Báo cáo của con", "Mọi lần quy tắc được thay đổi", "Mình đang bị ghi lại những gì?",
                   "ring-label", "Bố/Mẹ"):
        assert needle in kid, needle
    assert "Xin thêm giờ" not in kid                                             # no endpoint yet -> no dead button
    assert "Quay lại" in render("child_home.html", role="parent")                # preview banner + back link
