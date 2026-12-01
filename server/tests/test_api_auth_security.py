import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")
pytest.importorskip("httpx")

from datetime import timedelta  # noqa: E402

from conftest import PASSWORD, make_settings, register  # noqa: E402


def test_swagger_ui_and_openapi_are_served(client):
    assert client.get("/docs").status_code == 200
    spec = client.get("/openapi.json").json()
    assert "/api/v1/enroll" in spec["paths"] and "/api/v1/heartbeat" in spec["paths"]


def test_demo_flow_register_create_child_and_pairing_code(client):
    mom = register(client)
    kid = mom.child("Minh")
    code = mom.pairing_code(kid["id"])
    assert len(code) == 8
    assert [c["name"] for c in client.get("/api/v1/parent/children").json()] == ["Minh"]


def test_writes_need_csrf_and_security_headers_present(client, parent):
    r = client.post("/api/v1/parent/children", json={"name": "X"})                       # no token
    assert r.status_code == 403 and r.json()["error"] == "csrf_failed"
    r = client.post("/api/v1/parent/children", json={"name": "X"}, headers={"X-CSRF-Token": "wrong"})
    assert r.status_code == 403
    r = client.post("/api/v1/parent/children", json={"name": "X"}, headers={**parent.h, "Origin": "https://evil.example"})
    assert r.status_code == 403
    ok = client.post("/api/v1/parent/children", json={"name": "X"}, headers=parent.h)
    assert ok.status_code == 201
    assert ok.headers["x-content-type-options"] == "nosniff" and "default-src 'self'" in ok.headers["content-security-policy"]


def test_session_cookie_flags_and_server_side_logout(client, parent):
    r = client.post("/api/v1/parent/auth/login", json={"login": parent.email, "password": PASSWORD})
    cookie_header = r.headers["set-cookie"].lower()
    assert "httponly" in cookie_header and "samesite=lax" in cookie_header
    old_cookie = client.cookies.get("og_session")
    csrf = r.json()["csrf_token"]
    assert client.post("/api/v1/parent/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
    client.cookies.set("og_session", old_cookie)                       # replay the old cookie
    assert client.get("/api/v1/parent/auth/me").status_code == 401      # session was deleted server-side


def test_secure_cookie_by_default(tmp_path):
    from fastapi.testclient import TestClient
    from openguard_server.main import create_app
    app = create_app(make_settings(tmp_path, dev_insecure_cookies=False))
    with TestClient(app, base_url="https://testserver") as c:
        r = c.post("/api/v1/parent/auth/register", json={"email": "a@example.com", "password": PASSWORD, "display_name": "A"})
        assert "secure" in r.headers["set-cookie"].lower()


def test_five_wrong_passwords_lock_account_for_15_minutes(client, parent, app, other_client):
    for _ in range(5):
        r = other_client.post("/api/v1/parent/auth/login", json={"login": parent.email, "password": "wrong password!"})
        assert r.status_code == 401
    # correct password is refused while locked, with the same generic message
    r = other_client.post("/api/v1/parent/auth/login", json={"login": parent.email, "password": PASSWORD})
    assert r.status_code == 401 and r.json()["error"] == "invalid_credentials"
    unknown = other_client.post("/api/v1/parent/auth/login", json={"login": "nobody@example.com", "password": "x"})
    assert unknown.json()["detail"] == r.json()["detail"]               # no user enumeration
    # after the lock expires the account works again
    from openguard_server.models import Parent
    from openguard_server.timeutil import utcnow
    with app.state.session_factory() as db:
        acct = db.query(Parent).filter_by(login=parent.email).one()
        assert acct.locked_until > utcnow() + timedelta(minutes=14)
        acct.locked_until = utcnow() - timedelta(seconds=1)
        db.commit()
    assert other_client.post("/api/v1/parent/auth/login", json={"login": parent.email, "password": PASSWORD}).status_code == 200


def test_weak_password_and_duplicate_email_rejected(client, parent):
    r = client.post("/api/v1/parent/auth/register", json={"email": "x@example.com", "password": "short", "display_name": "X"})
    assert r.status_code == 422
    r = client.post("/api/v1/parent/auth/register", json={"email": parent.email, "password": PASSWORD, "display_name": "Y"})
    assert r.status_code == 409


def test_idor_parent_b_cannot_touch_parent_a_child(client, other_client, parent, kid, agent):
    b = register(other_client, "dad@example.com", "Dad")
    cid = kid["id"]
    base = f"/api/v1/parent/children/{cid}"
    probes = [("get", base, None), ("patch", base, {"name": "hacked"}), ("delete", base, None),
              ("get", base + "/devices", None), ("get", base + "/policy", None),
              ("put", base + "/policy", _policy_body(client, parent, cid)),
              ("post", base + "/pairing-code", None), ("post", base + "/commands", {"cmd": "lock"}),
              ("get", base + "/commands", None), ("get", base + "/audit", None), ("get", base + "/requests", None),
              ("get", base + "/reports/usage", None), ("get", base + "/reports/apps", None), ("get", base + "/export.csv", None),
              ("post", base + "/child-login", {"login": "sneaky", "password": PASSWORD}),
              ("delete", f"/api/v1/parent/devices/{agent.device_id}", None)]
    for method, url, body in probes:
        kwargs = {"headers": b.h}
        if body is not None:
            kwargs["json"] = body
        r = getattr(other_client, method)(url, **kwargs)
        assert r.status_code == 404, (method, url, r.status_code, r.text)
    # the data is untouched and B's listing is empty
    assert other_client.get("/api/v1/parent/children").json() == []
    assert client.get(base).json()["name"] == "Minh"
    r = other_client.request("DELETE", base + "/data", json={"confirm": "Minh"}, headers=b.h)
    assert r.status_code == 404


def _policy_body(client, parent, cid):
    p = client.get(f"/api/v1/parent/children/{cid}/policy").json()
    for k in ("version", "child_id", "issued_at", "set_by"):
        p.pop(k)
    return p


def test_child_view_login_is_read_only_and_sees_no_ips(client, parent, kid):
    r = client.post(f"/api/v1/parent/children/{kid['id']}/child-login", json={"login": "minh", "password": PASSWORD}, headers=parent.h)
    assert r.status_code == 201
    from fastapi.testclient import TestClient
    with TestClient(client.app) as kidc:
        login = kidc.post("/api/v1/parent/auth/login", json={"login": "minh", "password": PASSWORD})
        assert login.status_code == 200 and login.json()["account"]["role"] == "child_view"
        h = {"X-CSRF-Token": login.json()["csrf_token"]}
        assert kidc.get(f"/api/v1/parent/children/{kid['id']}").status_code == 200
        assert kidc.put(f"/api/v1/parent/children/{kid['id']}/policy", json={}, headers=h).status_code == 403
        assert kidc.post(f"/api/v1/parent/children/{kid['id']}/commands", json={"cmd": "lock"}, headers=h).status_code == 403
        assert kidc.post(f"/api/v1/parent/children/{kid['id']}/pairing-code", headers=h).status_code == 403
        audit = kidc.get(f"/api/v1/parent/children/{kid['id']}/audit").json()
        assert audit and all("ip" not in row and "old_value" not in row for row in audit)
        assert [c["id"] for c in kidc.get("/api/v1/parent/children").json()] == [kid["id"]]


def test_enroll_rate_limit(tmp_path):
    from fastapi.testclient import TestClient
    from openguard_server.main import create_app
    app = create_app(make_settings(tmp_path, rate_limits={"login": (100, 60), "register": (100, 60), "enroll": (3, 60),
                                                          "refresh": (100, 60), "uninstall": (100, 60)}))
    with TestClient(app) as c:
        body = {"code": "ABCD2345", "fingerprint": "f" * 16, "hostname": "h", "os": "o", "agent_version": "1"}
        codes = [c.post("/api/v1/enroll", json=body).status_code for _ in range(5)]
        assert codes[:3] == [400, 400, 400] and codes[3:] == [429, 429]


def test_referrer_policy_lets_browsers_send_a_real_origin_on_form_posts(client):
    """Regression: 'no-referrer' makes Chrome send 'Origin: null' on same-origin form POSTs, which origin_ok() refuses
    (login showed 'cross-origin request refused'). 'same-origin' keeps Origin intact for our own pages."""
    r = client.get("/login")
    assert r.headers["referrer-policy"] == "same-origin"
    host = "testserver"
    form = {"login": "nobody@example.com", "password": "x" * 12}
    ok_origin = client.post("/login", data=form, headers={"Origin": f"http://{host}", "Host": host})
    assert ok_origin.status_code != 403                       # wrong credentials -> 401, but NOT a CSRF refusal
    null_origin = client.post("/login", data=form, headers={"Origin": "null", "Host": host})
    assert null_origin.status_code == 403                     # still refuses a genuinely opaque/cross origin
