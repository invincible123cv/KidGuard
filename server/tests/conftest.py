"""Fixtures for the full-stack API tests. Heavy imports happen INSIDE fixtures so this file always
imports; the test modules themselves call pytest.importorskip('fastapi'/'sqlalchemy'/'httpx')."""
import base64
import uuid

import pytest

PASSWORD = "correct horse battery"


def make_settings(tmp_path, **over):
    from openguard_server.config import Settings
    base = dict(db_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", master_key=b"m" * 32, token_key=b"t" * 32,
                pepper=b"p" * 32, secrets_dir=tmp_path / "secrets", dev_insecure_cookies=True,
                run_background_jobs=False, rate_limits={"login": (1000, 60), "register": (1000, 60), "enroll": (1000, 60),
                                                         "refresh": (1000, 60), "uninstall": (1000, 60)},
                data_dir=tmp_path / "nodata")          # no default_profile json -> built-in profile
    base.update(over)
    return Settings(**base)


@pytest.fixture()
def app(tmp_path):
    from openguard_server.main import create_app
    return create_app(make_settings(tmp_path))


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:        # `with` runs the lifespan (binds the WebSocket hub to the loop)
        yield c


@pytest.fixture()
def other_client(app):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:        # a second browser with its own cookie jar
        yield c


class Parent:
    """Logged-in parent helper."""

    def __init__(self, client, email, csrf):
        self.c, self.email, self.csrf = client, email, csrf

    @property
    def h(self):
        return {"X-CSRF-Token": self.csrf}

    def child(self, name="Minh", age=9):
        r = self.c.post("/api/v1/parent/children", json={"name": name, "age": age}, headers=self.h)
        assert r.status_code == 201, r.text
        return r.json()

    def pairing_code(self, child_id):
        r = self.c.post(f"/api/v1/parent/children/{child_id}/pairing-code", headers=self.h)
        assert r.status_code == 201, r.text
        return r.json()["code"]


def register(client, email="mom@example.com", name="Mom"):
    r = client.post("/api/v1/parent/auth/register", json={"email": email, "password": PASSWORD, "display_name": name})
    assert r.status_code == 201, r.text
    return Parent(client, email, r.json()["csrf_token"])


class Agent:
    def __init__(self, client, data, key):
        self.c, self.d, self.key = client, data, key
        self.device_id, self.child_id = data["device_id"], data["child_id"]

    @property
    def h(self):
        return {"Authorization": "Bearer " + self.d["access_token"]}

    def heartbeat(self, **over):
        body = dict(agent_version="1.0.0", policy_version=1, state="ok", used_seconds_today=60, remaining_seconds=3000,
                    agent_time=_now_iso(), clock_suspect=False, acked_commands=[])
        body.update(over)
        return self.c.post("/api/v1/heartbeat", json=body, headers=self.h)

    def event(self, **over):
        e = dict(ts=_now_iso(), device_id=self.device_id, child_id=self.child_id, type="app_stop", subject="Minecraft",
                 duration_sec=120, policy_id=1)
        e.update(over)
        return e

    def post_events(self, events, batch_id=None, key=True):
        batch_id = batch_id or str(uuid.uuid4())
        headers = dict(self.h)
        if key:
            headers["Idempotency-Key"] = batch_id
        return self.c.post("/api/v1/events", json={"batch_id": batch_id, "events": events}, headers=headers)


def _now_iso():
    from openguard_server.timeutil import to_iso, utcnow
    return to_iso(utcnow())


def enroll(client, parent, child_id, fingerprint="fp-" + "a" * 16):
    code = parent.pairing_code(child_id)
    r = client.post("/api/v1/enroll", json={"code": code, "fingerprint": fingerprint, "hostname": "PC-01",
                                           "os": "Windows 11", "agent_version": "1.0.0"})
    assert r.status_code == 200, r.text
    data = r.json()
    return Agent(client, data, base64.b64decode(data["policy_key"]))


@pytest.fixture()
def parent(client):
    return register(client)


@pytest.fixture()
def kid(parent):
    return parent.child()


@pytest.fixture()
def agent(client, parent, kid):
    return enroll(client, parent, kid["id"])
