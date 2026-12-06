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
