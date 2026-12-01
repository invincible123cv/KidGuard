"""End-to-end tests: the REAL agent code talking to the REAL server over HTTP on 127.0.0.1.

What is real here:   server (FastAPI + SQLAlchemy + SQLite), agent engine / sync client / store / signing.
What is simulated:   the Windows platform (FakePlatform: no real sessions, locks or tray), TLS (plain HTTP with
                     OPENGUARD_ALLOW_HTTP=1, development only; the certificate-pinning path is covered by agent/tests/test_sync.py).

Requires: fastapi, sqlalchemy, uvicorn, httpx  (pip install -r server/requirements.txt -r server/requirements-dev.txt).
The WebSocket test additionally needs `websockets`.

NOTE FOR REVIEWERS: these tests were written in a sandbox that could not install FastAPI/SQLAlchemy, so they had not been executed
when this repository was packaged.  The contract cross-check (test_contract_crosscheck.py) was.  If a test here fails on your machine,
read the assertion message first: it names the step of the protocol that disagreed.
"""
import os
import socket
import threading
import time
import uuid
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")
pytest.importorskip("uvicorn")
httpx = pytest.importorskip("httpx")

from conftest import load_agent_helpers  # noqa: E402

from openguard_agent.clock import TrustedClock  # noqa: E402
from openguard_agent.config import AgentConfig  # noqa: E402
from openguard_agent.engine import Engine  # noqa: E402
from openguard_agent.secure import SecretBox  # noqa: E402
from openguard_agent.store import Store  # noqa: E402
from openguard_agent.sync import client as sync_client  # noqa: E402
from openguard_agent.sync.api import ApiClient  # noqa: E402
from openguard_agent.winplat import FakePlatform  # noqa: E402

H = load_agent_helpers()
PASSWORD = "correct horse battery staple"
UUID_RE = __import__("re").compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


# ======================================================================================== fixtures
class LiveServer:
    def __init__(self, tmp_path):
        import uvicorn
        from openguard_server.config import Settings
        from openguard_server.main import create_app
        settings = Settings(
            db_url=f"sqlite:///{(tmp_path / 'server.db').as_posix()}", master_key=os.urandom(32), token_key=os.urandom(32),
            pepper=os.urandom(32), secrets_dir=tmp_path / "secrets", dev_insecure_cookies=True, run_background_jobs=False,
            rate_limits={"login": (1000, 60), "register": (1000, 60), "enroll": (1000, 60), "refresh": (1000, 60), "uninstall": (1000, 60)},
            data_dir=tmp_path / "nodata")
        self.app = create_app(settings)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("the test server did not start within 10 s")

    def stop(self):
        self.server.should_exit = True
        self.thread.join(10)

    def db(self):
        return self.app.state.session_factory()


class ParentClient:
    """A parent in a 'browser' with its own cookie jar and CSRF token."""

    def __init__(self, url, email="mom@example.com", name="Mom"):
        self.http = httpx.Client(base_url=url, timeout=15)
        self.email = email
        r = self.http.post("/api/v1/parent/auth/register", json={"email": email, "password": PASSWORD, "display_name": name})
        assert r.status_code == 201, f"parent registration failed: {r.status_code} {r.text}"
        self.csrf = r.json()["csrf_token"]

    @property
    def h(self):
        return {"X-CSRF-Token": self.csrf}

    def add_child(self, name="Minh", age=9):
        r = self.http.post("/api/v1/parent/children", json={"name": name, "age": age}, headers=self.h)
        assert r.status_code == 201, r.text
        return r.json()

    def pairing_code(self, child_id):
        r = self.http.post(f"/api/v1/parent/children/{child_id}/pairing-code", headers=self.h)
        assert r.status_code == 201, r.text
        return r.json()["code"]

    def command(self, child_id, cmd, minutes=None):
        body = {"cmd": cmd}
        if minutes is not None:
            body["minutes"] = minutes
        r = self.http.post(f"/api/v1/parent/children/{child_id}/commands", json=body, headers=self.h)
        assert r.status_code == 201, r.text
        return r.json()

    def edit_policy(self, child_id, **quota):
        p = self.http.get(f"/api/v1/parent/children/{child_id}/policy").json()
        for k in ("version", "child_id", "issued_at", "set_by"):
            p.pop(k)
        p["quota"].update(quota)
        r = self.http.put(f"/api/v1/parent/children/{child_id}/policy", json=p, headers=self.h)
        assert r.status_code == 200, r.text
        return r.json()["version"]

    def get(self, path):
        return self.http.get(path)


class AgentBox:
    """The real agent engine + sync client, enrolled against the live server.  Real clocks (the server compares agent_time)."""

    def __init__(self, tmp_path, url, code, username="kid"):
        self.url = url
        self.cfg = AgentConfig(mode="server", server_url=url, managed_users=[username], data_dir=str(tmp_path), tray_required=False)
        self.store = Store(tmp_path / "agent.db", SecretBox(os.urandom(32)))
        self.plat = FakePlatform(username)
        self.eng = Engine(self.cfg, self.store, self.plat, TrustedClock())
        self.api = ApiClient(url)
        self.eng.enroll_result(sync_client.enroll(self.api, code))
        self.eng.start()
        self.sync = sync_client.SyncClient(self.eng, self.api)

    def ticks(self, n=3):
        for _ in range(n):
            self.eng.tick()
            time.sleep(0.01)

    def outbox(self):
        """Drain (type, subject) pairs WITHOUT acking the batch twice: callers use this only when they do not need the upload."""
        return H.outbox_types(self.eng)


@pytest.fixture()
def srv(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENGUARD_ALLOW_HTTP", "1")                    # plain http, local development only
    s = LiveServer(tmp_path)
    yield s
    s.stop()


@pytest.fixture()
def world(srv, tmp_path):
    """One parent, one child, one enrolled agent."""
    parent = ParentClient(srv.url)
    kid = parent.add_child()
    agent_dir = tmp_path / "agent"
    agent_dir.mkdir()
    agent = AgentBox(agent_dir, srv.url, parent.pairing_code(kid["id"]))
    return parent, kid, agent


# ======================================================================================== scenarios
def test_01_enrollment_records_consent_and_the_code_is_single_use(srv, tmp_path):
    parent = ParentClient(srv.url)
    kid = parent.add_child("Lan", 8)
    code = parent.pairing_code(kid["id"])
    (tmp_path / "a").mkdir()
    agent = AgentBox(tmp_path / "a", srv.url, code)

    assert UUID_RE.match(agent.eng.device_id) and agent.eng.child_id == kid["id"]
    assert agent.eng.policy is not None and agent.eng.policy.version == 1
    assert agent.eng.policy.set_by, "the child must be able to see WHO set the rules"

    audit = parent.get(f"/api/v1/parent/children/{kid['id']}/audit").json()
    consent = [a for a in audit if a["action"] == "device.enroll"]
    assert consent and consent[0]["new_value"]["consent_given_by"] == parent.email

    devices = parent.get(f"/api/v1/parent/children/{kid['id']}/devices").json()
    assert len(devices) == 1 and devices[0]["id"] == agent.eng.device_id and not devices[0]["revoked"]

    with pytest.raises(ValueError):                                      # the same code again
        sync_client.enroll(ApiClient(srv.url), code)
    with pytest.raises(ValueError):                                      # a made-up code
        sync_client.enroll(ApiClient(srv.url), "ZZZZ-9999")


def test_02_parent_policy_edit_reaches_the_agent_and_the_child_can_read_it(world):
    parent, kid, agent = world
    assert agent.sync.heartbeat()
    v = parent.edit_policy(kid["id"], weekday_minutes=90)
    assert v == 2
    assert agent.sync.heartbeat(), "heartbeat should succeed and carry the policy_changed command"
    assert agent.eng.policy.version == 2, "agent did not apply version 2 (signature or schema disagreement?)"
    assert agent.eng.policy.weekday_minutes == 90
    notes = [r["summary"] for r in agent.store.rule_changes()]
    assert any("90" in n for n in notes), f"the child-readable rule-change log should mention the new limit: {notes}"
    # nothing new -> the cheap 304 path
    assert agent.sync.fetch_policy()


def test_03_urgent_commands_apply_and_are_acknowledged(world):
    parent, kid, agent = world
    agent.sync.heartbeat()
    parent.command(kid["id"], "add_minutes", 15)
    assert agent.sync.heartbeat()
    assert agent.eng.tracker.bonus == 900, "add_minutes 15 should add 900 s to the bonus pool"
    assert agent.sync.heartbeat()                                        # carries the acknowledgement
    log = parent.get(f"/api/v1/parent/children/{kid['id']}/commands").json()
    row = [r for r in log if r["cmd"] == "add_minutes"][0]
    assert row["sent_after"] is not None and row["acked_after"] is not None, f"latency log incomplete: {row}"
    assert agent.sync.heartbeat() and agent.eng.tracker.bonus == 900     # not applied twice

    parent.command(kid["id"], "lock")
    agent.sync.heartbeat()
    agent.ticks(3)
    assert agent.eng.tracker.parent_lock and agent.eng.public_state()["state"] == "locked_parent"
    assert agent.plat.locked, "a parent lock must lock the Windows session (FakePlatform records it)"
    parent.command(kid["id"], "unlock")
    agent.sync.heartbeat()
    agent.ticks(2)
    assert not agent.eng.tracker.parent_lock


def test_04_events_survive_offline_and_are_stored_exactly_once(world, srv):
    parent, kid, agent = world
    agent.sync.heartbeat()
    real_api = agent.sync.api
    agent.sync.api = ApiClient("http://127.0.0.1:9", timeout=1)          # nothing listens on port 9: "network down"
    agent.sync._access = None
    assert not agent.sync.heartbeat() and not agent.eng.sync_ok
    agent.eng.emit("blocked_domain", "tiktok.example")
    agent.eng.emit("domain_query", "wikipedia.org")
    agent.ticks(5)                                                       # still enforcing and counting while offline
    assert agent.store.outbox_count() >= 2

    agent.sync.api = real_api
    agent.sync._access = None
    # the response of a successful upload is "lost": the server already has the batch, the agent does not know it
    bid, events = agent.store.next_batch(200)
    token = agent.sync.access_token()
    first = real_api.request("POST", "/api/v1/events", {"batch_id": bid, "events": events}, token, {"Idempotency-Key": bid})
    assert first.ok and first.data["duplicate"] is False, first.data
    assert agent.store.outbox_count() >= 2                               # agent still thinks it must send them
    assert agent.sync.upload_events() >= 2                               # identical batch re-sent -> duplicate:true -> acked
    assert agent.store.outbox_count() == 0

    from openguard_server.models import Event
    with srv.db() as db:
        blocked = db.query(Event).filter(Event.type == "blocked_domain", Event.subject == "tiktok.example").count()
    assert blocked == 1, f"the blocked_domain event was stored {blocked} times; it must be exactly once"
    assert parent.get(f"/api/v1/parent/children/{kid['id']}/reports/blocks").json()["total"] == 1


def test_05_tampered_policy_is_rejected_old_one_kept_and_the_server_is_told(world, srv):
    parent, kid, agent = world
    agent.sync.heartbeat()
    r = agent.sync._call("GET", "/api/v1/policy")
    assert r is not None and r.ok
    forged = dict(r.data)
    forged["quota"] = {"weekday_minutes": 1440, "weekend_minutes": 1440}      # a child editing the cached JSON / a MITM
    forged["version"] = 99
    assert not agent.eng.accept_policy(forged)
    assert agent.eng.policy.version == 1 and agent.eng.policy.weekday_minutes != 1440
    assert agent.sync.upload_events() > 0
    from openguard_server.models import Event
    with srv.db() as db:
        n = db.query(Event).filter(Event.type == "tamper", Event.subject == "policy_rejected").count()
    assert n >= 1, "the server should have recorded tamper:policy_rejected"


def test_06_revoking_a_device_unenrolls_the_agent(world):
    parent, kid, agent = world
    assert agent.sync.heartbeat()
    r = parent.http.delete(f"/api/v1/parent/devices/{agent.eng.device_id}", headers=parent.h)
    assert r.status_code == 204, r.text
    assert not agent.sync.heartbeat()
    assert agent.eng.unmanaged_reason == "revoked"
    assert agent.eng.policy is None and agent.store.get_secret("refresh_token") is None
    assert agent.eng.public_state()["unmanaged_reason"] == "revoked"


def test_07_uninstall_needs_the_owning_parent(world, srv):
    parent, kid, agent = world
    agent.sync.heartbeat()
    other = ParentClient(srv.url, "dad@example.com", "Dad")               # a different account (not the owner)
    ok, msg = agent.sync.uninstall_authorize("mom@example.com", "wrong password here")
    assert not ok
    ok, msg = agent.sync.uninstall_authorize(other.email, PASSWORD)
    assert not ok, "an account that does not own this computer must not be able to uninstall it"
    ok, msg = agent.sync.uninstall_authorize(parent.email, PASSWORD)
    assert ok, msg
    audit = parent.get(f"/api/v1/parent/children/{kid['id']}/audit").json()
    assert any(a["action"] == "device.uninstall" for a in audit)
    assert not agent.sync.heartbeat(), "after a legal uninstall the device is revoked on the server"


def test_08_another_parent_cannot_see_or_change_this_child(world, srv):
    parent, kid, agent = world
    other = ParentClient(srv.url, "stranger@example.com", "Stranger")
    cid = kid["id"]
    for path in (f"/api/v1/parent/children/{cid}", f"/api/v1/parent/children/{cid}/policy",
                 f"/api/v1/parent/children/{cid}/reports/apps", f"/api/v1/parent/children/{cid}/audit",
                 f"/api/v1/parent/children/{cid}/devices", f"/api/v1/parent/children/{cid}/commands"):
        assert other.get(path).status_code == 404, f"{path} leaked a foreign child's data"
    r = other.http.post(f"/api/v1/parent/children/{cid}/commands", json={"cmd": "lock"}, headers=other.h)
    assert r.status_code == 404
    r = other.http.post(f"/api/v1/parent/children/{cid}/pairing-code", headers=other.h)
    assert r.status_code == 404
    assert other.http.delete(f"/api/v1/parent/devices/{agent.eng.device_id}", headers=other.h).status_code == 404
    assert other.get("/api/v1/parent/children").json() == []
    # and no request without the CSRF header may change anything
    assert parent.http.post(f"/api/v1/parent/children/{cid}/commands", json={"cmd": "lock"}).status_code in (400, 403)


def test_09_websocket_push_applies_a_command_within_five_seconds(world):
    pytest.importorskip("websockets")
    from openguard_agent.sync.ws import WsClient
    parent, kid, agent = world
    agent.sync.heartbeat()
    stop = threading.Event()
    th = threading.Thread(target=WsClient(agent.sync).run, args=(stop,), daemon=True)
    th.start()
    try:
        for _ in range(100):
            if agent.sync.ws_connected:
                break
            time.sleep(0.1)
        assert agent.sync.ws_connected, "the agent could not open the WebSocket (see the server log)"
        t0 = time.monotonic()
        parent.command(kid["id"], "lock")
        while time.monotonic() - t0 < 5 and not agent.eng.tracker.parent_lock:
            time.sleep(0.05)
        latency = time.monotonic() - t0
        assert agent.eng.tracker.parent_lock, "command was not applied within 5 s over the WebSocket"
        print(f"\nWebSocket dashboard->agent latency: {latency:.2f} s")
        time.sleep(0.5)
        log = parent.get(f"/api/v1/parent/children/{kid['id']}/commands").json()
        assert log[0]["acked_after"] is not None, "the agent should acknowledge over the socket"
    finally:
        stop.set()


def test_10_heartbeat_and_events_carry_no_personal_data(world, srv):
    parent, kid, agent = world
    agent.eng.emit("domain_query", "www.example.org")
    agent.sync.heartbeat()
    agent.sync.upload_events()
    from openguard_server.models import Event
    with srv.db() as db:
        cols = {c.name for c in Event.__table__.columns}
    assert cols == {"id", "ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}, cols
    # the server refuses anything outside the seven fields, even from an authenticated agent
    tok = agent.sync.access_token()
    ev = {"ts": "2026-11-27T09:00:00Z", "device_id": agent.eng.device_id, "child_id": agent.eng.child_id, "type": "domain_query",
          "subject": "www.example.org", "duration_sec": 0, "policy_id": 1, "url": "https://www.example.org/private?q=1"}
    bid = str(uuid.uuid4())
    r = agent.api.request("POST", "/api/v1/events", {"batch_id": bid, "events": [ev]}, tok, {"Idempotency-Key": bid})
    assert r.status == 422
