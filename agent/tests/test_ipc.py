import http.client
import json

import pytest

from openguard_agent.ipc.client import IpcClient, IpcUnavailable
from openguard_agent.ipc.server import IpcServer
from tests.helpers import FakeTime, make_engine, run_ticks


@pytest.fixture()
def ipc(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    calls = []
    srv = IpcServer(eng, tmp_path, 0, lambda e, p, totp: (calls.append((e, p)) or (p == "good", "ok" if p == "good" else "Email or password is wrong.")))
    srv.start()
    yield eng, srv, IpcClient(tmp_path), calls, t
    srv.stop()


def raw(srv, method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=3)
    c.request(method, path, body=json.dumps(body) if body else None, headers=headers or {})
    r = c.getresponse(); data = r.read(); c.close()
    return r.status, data


def test_state_and_tray_heartbeat_roundtrip(ipc):
    eng, srv, cli, calls, t = ipc
    run_ticks(eng, t, 5)
    st = cli.state()
    assert st["state"] == "ok" and st["used_seconds"] >= 4 and "remaining_seconds" in st
    assert not eng.tray_alive()
    cli.tray_beat()
    assert eng.tray_alive()


def test_token_required_and_host_checked(ipc):
    eng, srv, cli, calls, t = ipc
    assert raw(srv, "GET", "/v1/state")[0] == 401
    assert raw(srv, "GET", "/v1/state", {"X-OG-Token": "wrong"})[0] == 401
    good = {"X-OG-Token": srv.token}
    assert raw(srv, "GET", "/v1/state", {**good, "Host": "evil.example.com"})[0] == 403      # DNS-rebinding defence
    assert raw(srv, "GET", "/v1/state", good)[0] == 200


def test_requests_become_events_and_are_rate_limited(ipc):
    eng, srv, cli, calls, t = ipc
    assert cli.request_more_time(15)["ok"] and not cli.request_more_time(15)["ok"]
    assert cli.request_unblock("www.example.com")["ok"]
    assert eng.store.outbox_count() >= 2


def test_notification_ack(ipc):
    eng, srv, cli, calls, t = ipc
    ids = [n["id"] for n in cli.state()["notifications"]]
    assert ids
    cli.ack(ids)
    assert cli.state()["notifications"] == []


def test_uninstall_is_rate_limited_so_a_child_cannot_hammer_the_parent_login(ipc):
    eng, srv, cli, calls, t = ipc
    for _ in range(3):
        assert not cli.uninstall("p@example.com", "guess")["ok"]
    r = cli.uninstall("p@example.com", "good")
    assert not r["ok"] and "Too many" in r["message"] and len(calls) == 3


def test_client_reports_unavailable_when_service_is_down(tmp_path):
    with pytest.raises(IpcUnavailable):
        IpcClient(tmp_path).state()


def test_state_contains_no_secrets(ipc):
    eng, srv, cli, calls, t = ipc
    blob = json.dumps(cli.state())
    for bad in ("refresh_token", "access_token", "policy_key", "hmac", srv.token):
        assert bad not in blob
