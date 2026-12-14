import re

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")
pytest.importorskip("httpx")

from conftest import PASSWORD  # noqa: E402


def csrf_from(html: str) -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def test_html_register_login_and_pages_render(client):
    r = client.post("/register", data={"display_name": "Mom <b>x</b>", "email": "html@example.com", "password": PASSWORD},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    page = client.get("/dashboard")
    assert page.status_code == 200 and "Mom &lt;b&gt;x&lt;/b&gt;" in page.text           # escaped
    token = csrf_from(page.text)
    r = client.post("/children", data={"name": "<script>alert(1)</script>", "age": "9", "csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    dash = client.get("/dashboard")
    assert "<script>alert(1)</script>" not in dash.text and "&lt;script&gt;" in dash.text
    child_url = re.search(r'href="(/children/[0-9a-f-]+)"', dash.text).group(1)
    for suffix in ("", "/policy", "/reports", "/requests", "/audit", "/as-child"):
        assert client.get(child_url + suffix).status_code == 200, suffix
    assert client.get(child_url + "/export.csv").headers["content-type"].startswith("text/csv")


def test_html_post_without_csrf_is_refused_and_bad_login_is_generic(client):
    client.post("/register", data={"display_name": "M", "email": "m@example.com", "password": PASSWORD})
    assert client.post("/children", data={"name": "X"}).status_code == 403
    r = client.post("/login", data={"login": "m@example.com", "password": "wrong password!"})
    assert r.status_code == 401 and "Thông tin đăng nhập không đúng" in r.text


def test_policy_form_roundtrip_creates_new_version_and_logs_it(client):
    client.post("/register", data={"display_name": "M", "email": "p@example.com", "password": PASSWORD})
    token = csrf_from(client.get("/dashboard").text)
    client.post("/children", data={"name": "Kid", "csrf_token": token})
    cid = re.search(r'href="/children/([0-9a-f-]+)"', client.get("/dashboard").text).group(1)
    form = {"csrf_token": token, "weekday_minutes": "75", "weekend_minutes": "150", "app_count": "0", "offline_expiry_days": "10",
            "safesearch": "1", "block_domains": "example.com # demo", "allow_domains": "", "exempt_domains": "", "budgets": "",
            **{f"cat_{c}": "allow" for c in ("education", "entertainment", "social", "games", "age_inappropriate", "uncategorised")},
            **{f"slot_{d}_{i}": "1" for d in range(7) for i in range(14, 40)}}
    r = client.post(f"/children/{cid}/policy", data=form, follow_redirects=False)
    assert r.status_code == 303
    page = client.get(f"/children/{cid}/policy").text
    assert 'value="75"' in page and "example.com # demo" in page
    audit = client.get(f"/children/{cid}/audit").text
    assert "Giới hạn ngày đi học: 120 -&gt; 75 phút" in audit      # display-only translation; the stored summary stays English
    bad = client.post(f"/children/{cid}/policy", data=dict(form, weekday_minutes="abc"))
    assert bad.status_code == 422 and "phải là số nguyên" in bad.text
    url_rule = client.post(f"/children/{cid}/policy", data=dict(form, block_domains="https://evil.example/path"))
    assert url_rule.status_code == 422


def test_other_parent_gets_404_page_for_foreign_child(client, other_client):
    client.post("/register", data={"display_name": "A", "email": "a1@example.com", "password": PASSWORD})
    token = csrf_from(client.get("/dashboard").text)
    client.post("/children", data={"name": "Kid", "csrf_token": token})
    cid = re.search(r'href="/children/([0-9a-f-]+)"', client.get("/dashboard").text).group(1)
    other_client.post("/register", data={"display_name": "B", "email": "b1@example.com", "password": PASSWORD})
    for suffix in ("", "/policy", "/reports", "/audit", "/as-child"):
        assert other_client.get(f"/children/{cid}{suffix}").status_code == 404, suffix
    t2 = csrf_from(other_client.get("/dashboard").text)
    assert other_client.post(f"/children/{cid}/delete-data", data={"confirm": "Kid", "csrf_token": t2}).status_code == 404


def test_unauthenticated_dashboard_redirects_to_login(client):
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_pairing_page_gives_one_connection_code_and_warns_about_localhost(client, monkeypatch):
    from openguard_server.routers import dashboard
    from openguard_server.services.connect_code import parse_connect_code
    pin = "sha256:" + "cd" * 32
    monkeypatch.setattr(dashboard, "cert_fingerprint", lambda _path: pin)
    client.post("/register", data={"display_name": "M", "email": "pc@example.com", "password": PASSWORD})
    token = csrf_from(client.get("/dashboard").text)
    client.post("/children", data={"name": "Kid", "csrf_token": token})
    cid = re.search(r'href="/children/([0-9a-f-]+)"', client.get("/dashboard").text).group(1)
    page = client.post(f"/children/{cid}/pairing", data={"csrf_token": token})
    assert page.status_code == 200
    code = re.search(r"OGK1-[A-Za-z0-9_-]+", page.text).group(0)
    info = parse_connect_code(code)
    assert info["pin"] == pin and info["server"].startswith("https://") and len(info["code"]) == 8
    assert info["code"] in page.text                      # the 8-character code stays visible (the assignment's enrolment code)
    assert "localhost" in page.text or "127.0.0.1" in page.text or "testserver" in page.text
def test_password_errors_have_vietnamese_text_for_the_html_form():
    from openguard_server import security
    from openguard_server.routers.dashboard import vi_form_error, vi_password_error
    for pw in ("short", "x" * 500, "          ", "abcabcabcabc", "aaaaaaaaaaaa", "m@example.com"):
        err = security.validate_password(pw, "m@example.com")
        if err:
            vi = vi_password_error(err)
            assert vi != err and "Password" not in vi, err
    assert vi_form_error("weekday minutes must be a whole number") == "Số phút ngày đi học phải là số nguyên."
    assert vi_form_error("offline expiry days must be between 1 and 60") == "Số ngày chờ khi mất kết nối phải nằm trong khoảng 1 đến 60."


def test_html_error_pages_are_vietnamese_but_the_json_api_is_unchanged(client):
    from openguard_server import web_text
    assert web_text.error_vi(404, "child not found") == "Không tìm thấy nội dung này."
    assert web_text.error_vi(403, "read-only account").startswith("Tài khoản chỉ-xem")
    assert web_text.error_vi(418, "some new english") == "Yêu cầu không thể thực hiện."
    assert web_text.error_vi(500, "boom") == "Đã xảy ra lỗi. Hãy thử lại sau."
    assert web_text.error_vi(422, "Tên bạn nhập không khớp. Chưa xóa gì cả.").startswith("Tên bạn nhập")   # already Vietnamese
    html = client.get("/children/00000000-0000-0000-0000-000000000000/policy", follow_redirects=False)
    api = client.get("/api/v1/parent/children/00000000-0000-0000-0000-000000000000/audit")
    assert api.status_code in (401, 404) and "detail" in api.json()                 # JSON keeps {"error", "detail"} in English
    assert html.status_code in (303, 404)
