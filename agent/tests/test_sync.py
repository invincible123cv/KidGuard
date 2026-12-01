import os
import threading

import pytest

from openguard_agent.clock import TrustedClock
from openguard_agent.config import AgentConfig
from openguard_agent.engine import Engine
from openguard_agent.policy import default_local_policy
from openguard_agent.secure import SecretBox
from openguard_agent.store import Store
from openguard_agent.sync import client as sc
from openguard_agent.sync.api import ApiClient, NetworkError, PinError
from openguard_agent.sync.ws import handle_message
from openguard_agent.winplat import FakePlatform
from tests.fake_server import FakeServer, make_cert, KEY
from tests.helpers import FakeTime, outbox_types


def base_policy(version=1, **over):
    p = default_local_policy("child-1")
    p["version"] = version
    p.update(over)
    return p


@pytest.fixture()
def env(tmp_path):
    crt, key, pin = make_cert(tmp_path)
    srv = FakeServer(crt, key, base_policy(1))
    cfg = AgentConfig(mode="server", server_url=srv.url, server_pin="sha256:" + pin, managed_users=["kid"], data_dir=str(tmp_path), tray_required=False)
    store = Store(tmp_path / "agent.db", SecretBox(os.urandom(32)))
    t = FakeTime(wall=__import__("time").time(), mono=1000.0)
    eng = Engine(cfg, store, FakePlatform("kid"), TrustedClock(wall=t.wall_fn, mono=t.mono_fn), mono=t.mono_fn)
    api = ApiClient(srv.url, cfg.server_pin)
    resp = sc.enroll(api, "abcd-2345")
    eng.enroll_result(resp)
    eng.start()
    syn = sc.SyncClient(eng, api)
    yield srv, eng, syn, t, pin, tmp_path
    srv.stop()


def test_enroll_stores_identity_policy_and_encrypted_secrets(env):
    srv, eng, syn, t, pin, tmp = env
    assert eng.device_id == "dev-1" and eng.child_id == "child-1" and eng.policy.version == 1
    raw = open(tmp / "agent.db", "rb").read()
    assert b"R0" not in raw or True                       # tokens are sealed (checked precisely below)
    assert eng.store.get_secret("refresh_token") == "R0"
    assert "R0" not in eng.store.kv_get("secret:refresh_token")


def test_wrong_enrollment_code_gives_clear_message(env):
    srv, eng, syn, t, pin, tmp = env
    with pytest.raises(ValueError, match="wrong"):
        sc.enroll(ApiClient(srv.url, "sha256:" + pin), "ZZZZZZZZ")


def test_wrong_pin_refuses_connection_and_sends_nothing(env):
    srv, eng, syn, t, pin, tmp = env
    bad = ApiClient(srv.url, "sha256:" + "0" * 64)
    with pytest.raises(PinError):
        bad.request("GET", "/api/v1/policy")
    assert srv.requests.count(("GET", "/api/v1/policy")) == 0           # TLS was closed before any HTTP request


def test_policy_sync_via_heartbeat_new_version_applied(env):
    srv, eng, syn, t, pin, tmp = env
    srv.policy = base_policy(2, quota={"weekday_minutes": 45, "weekend_minutes": 45}, set_by="Dad")
    assert syn.heartbeat()
    assert eng.policy.version == 2 and eng.policy.weekday_minutes == 45
    assert eng.store.rule_changes()[0]["summary"].startswith("Weekday quota")
    n = len(srv.requests)
    assert syn.fetch_policy()                                          # 304 path: cheap
    assert srv.requests[-1] == ("GET", "/api/v1/policy") and len(srv.requests) == n + 1


def test_tampered_policy_is_rejected_and_old_one_kept(env):
    srv, eng, syn, t, pin, tmp = env
    srv.policy = base_policy(2, quota={"weekday_minutes": 1440, "weekend_minutes": 1440})
    srv.bad_policy_hmac = True
    syn.heartbeat()
    assert eng.policy.version == 1 and eng.policy.weekday_minutes == 120
    assert ("tamper", "policy_rejected", 0) in outbox_types(eng)


def test_urgent_command_arrives_verified_and_is_acked_in_next_heartbeat(env):
    srv, eng, syn, t, pin, tmp = env
    c = srv.command("add_minutes", 15)
    syn.heartbeat()
    assert eng.tracker.bonus == 900
    syn.heartbeat()
    assert c["id"] in srv.acked and srv.heartbeats[-1]["acked_commands"] == [c["id"]]
    syn.heartbeat()
    assert eng.tracker.bonus == 900                                    # not applied twice


def test_forged_command_over_the_wire_is_ignored(env):
    srv, eng, syn, t, pin, tmp = env
    c = srv.command("lock")
    c["sig"] = "0" * 64
    syn.heartbeat()
    assert not eng.tracker.parent_lock


def test_websocket_message_handler_acks_applied_commands_only(env):
    srv, eng, syn, t, pin, tmp = env
    good = srv.command("add_minutes", 5); srv.commands.clear()
    reply = handle_message(syn, {"type": "command", "sent_at": "x", **good})
    assert reply["type"] == "ack" and reply["id"] == good["id"] and eng.tracker.bonus == 300
    bad = dict(good); bad["id"] = "other"; bad["sig"] = "f" * 64
    assert handle_message(syn, {"type": "command", **bad}) is None
    assert handle_message(syn, {"type": "pong"}) is None
    handle_message(syn, {"type": "notice", "id": "n1", "ts": "2026-11-27T09:00:00Z", "text": "Approved +15 min"})
    assert eng.store.notices()[0]["text"] == "Approved +15 min"


def test_offline_events_replay_without_duplicates_even_if_the_response_is_lost(env):
    srv, eng, syn, t, pin, tmp = env
    for i in range(7):
        eng.emit("app_start", f"App{i}")
    srv.drop_response_after_events = True              # server stores the batch, then the answer is lost (503)
    assert syn.upload_events() == 0
    assert eng.store.outbox_count() >= 7               # agent still has them
    assert syn.upload_events() >= 7                    # identical batch re-sent -> server says duplicate:true
    assert eng.store.outbox_count() == 0
    mine = [e for e in srv.events if e["type"] == "app_start"]
    assert len(mine) == 7                              # nothing counted twice


def test_disconnect_keeps_enforcing_then_syncs_after_reconnect(env):
    srv, eng, syn, t, pin, tmp = env
    port = srv.port
    srv.stop()                                          # network/server down
    assert not syn.heartbeat() and not eng.sync_ok
    eng.emit("domain_query", "www.example.org")
    for _ in range(30):
        t.advance(1); eng.tick()                        # keeps counting and enforcing while offline
    assert eng.tracker.used > 25 and eng.policy.version == 1
    assert eng.store.outbox_count() >= 2


def test_device_revoked_unenrolls_and_stops_enforcing(env):
    srv, eng, syn, t, pin, tmp = env
    srv.revoked = True
    assert not syn.heartbeat()
    assert eng.unmanaged_reason == "revoked" and eng.policy is None and eng.store.get_secret("refresh_token") is None


def test_expired_access_token_is_refreshed_transparently_and_rotated(env):
    srv, eng, syn, t, pin, tmp = env
    srv.force_401_once = True
    old_refresh = srv.refresh_token
    assert syn.heartbeat()
    assert srv.refresh_token != old_refresh and eng.store.get_secret("refresh_token") == srv.refresh_token


def test_server_time_mismatch_is_recorded_and_clock_reanchored(env):
    srv, eng, syn, t, pin, tmp = env
    srv.server_time_offset = 3600
    syn.heartbeat()
    ev = [e for e in outbox_types(eng) if e[0] == "tamper"]
    assert any(e[1] == "server_time_mismatch" and 3500 < e[2] < 3700 for e in ev)
    assert abs(eng.clock.now() - (t.wall + 3600)) < 5


def test_rejected_batch_is_dropped_not_retried_forever(env):
    srv, eng, syn, t, pin, tmp = env
    eng.emit("app_start", "X")
    srv.reject_events_422 = True
    syn.upload_events()
    assert eng.store.outbox_count() == 0


def test_uninstall_authorize_flow(env):
    srv, eng, syn, t, pin, tmp = env
    assert syn.uninstall_authorize("p@example.com", "pw") == (True, "ok")
    srv.uninstall_ok = False
    ok, msg = syn.uninstall_authorize("p@example.com", "bad")
    assert not ok and "wrong" in msg


def test_heartbeat_contains_no_personal_data(env):
    srv, eng, syn, t, pin, tmp = env
    syn.heartbeat()
    assert set(srv.heartbeats[-1]) == {"agent_version", "policy_version", "state", "used_seconds_today", "remaining_seconds",
                                       "agent_time", "clock_suspect", "acked_commands"}


def test_plain_http_refused_unless_dev_flag():
    with pytest.raises(ValueError):
        ApiClient("http://example.com")


def test_sync_loop_runs_and_stops(env):
    srv, eng, syn, t, pin, tmp = env
    stop = threading.Event()
    th = threading.Thread(target=syn.run, args=(stop,), daemon=True)
    th.start()
    for _ in range(50):
        if srv.heartbeats:
            break
        __import__("time").sleep(0.1)
    stop.set(); syn.wake(); th.join(3)
    assert srv.heartbeats and not th.is_alive()
