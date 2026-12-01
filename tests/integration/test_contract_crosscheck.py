"""Cross-check the two halves of the contract WITHOUT a web server: whatever the real agent produces must be accepted by the real
server's wire schemas, and whatever the server signs must verify/parse in the agent.  Catches the classic "both sides pass their own
tests but disagree with each other" failure.  Needs only pydantic.
"""
import base64
import json
import os
import tempfile
import uuid
from pathlib import Path

import pytest

pytest.importorskip("pydantic")

from conftest import ROOT, load_agent_helpers  # noqa: E402

from openguard_agent import policy as agent_policy  # noqa: E402
from openguard_agent.events import iso_utc  # noqa: E402
from openguard_agent.sync import client as sync_client  # noqa: E402
from openguard_server import signing as server_signing  # noqa: E402
from openguard_server.schemas_core import (EnrollRequest, Event as ServerEvent, EventBatch, HeartbeatRequest, Policy as ServerPolicy,  # noqa: E402
                                           PolicyEditable, builtin_default_editable)

H = load_agent_helpers()
CHILD = str(uuid.uuid4())
DEVICE = str(uuid.uuid4())
KEY = os.urandom(32)


def server_policy(editable=None, version=1, set_by="Mom"):
    ed = dict(builtin_default_editable("Asia/Ho_Chi_Minh"))
    ed.update(editable or {})
    content = ServerPolicy(**ed, version=version, child_id=CHILD, issued_at="2026-11-27T09:00:00Z", set_by=set_by).model_dump()
    return server_signing.sign_policy(content, KEY)


# ---------------------------------------------------------------- server -> agent
def test_server_signed_default_policy_verifies_and_parses_in_agent():
    p = server_policy()
    assert agent_policy.verify_signature(p, KEY)
    pol = agent_policy.load_verified(p, KEY, expected_child_id=CHILD)
    assert pol.version == 1 and pol.weekday_minutes == 120 and pol.set_by == "Mom"


def test_shipped_data_profiles_are_accepted_by_both_sides():
    for name in ("default_profile_6_11.json", "sample_policy.json"):
        raw = json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))
        editable = {k: v for k, v in raw.items() if k in PolicyEditable.model_fields}
        p = server_policy(editable)
        agent_policy.load_verified(p, KEY, expected_child_id=CHILD)          # raises on any disagreement


def test_policy_with_every_rule_kind_roundtrips():
    ed = {"app_rules": [{"name": "Minecraft", "exe_names": ["minecraft.exe"], "action": "allow", "group": "games"},
                        {"name": "Chrome", "exe_names": ["chrome.exe"], "action": "allow"},
                        {"name": "Bad game", "exe_names": ["badgame.exe"], "action": "block", "reason": "Not for your age"},
                        {"name": "Renamed tool", "sha256": ["a" * 64], "action": "block"}],
          "app_budgets": [{"group": "games", "minutes": 30}],
          "domain_rules": [{"domain": "khanacademy.org", "action": "allow"}, {"domain": "tiktok.com", "action": "block"}],
          "exempt_domains": ["windowsupdate.com"], "categories": dict(builtin_default_editable()["categories"], games="block")}
    try:
        p = server_policy(ed)
    except Exception as e:                       # the server rejects the shape: show exactly which field, then fail the test
        pytest.fail(f"server schema rejected a rule shape the agent supports: {e}")
    pol = agent_policy.load_verified(p, KEY, expected_child_id=CHILD)
    assert pol.budget_seconds("games") == 1800
    assert any(r.action == "block" for r in pol.domain_rules)


def test_server_signed_commands_are_verified_by_the_agent_and_a_changed_field_is_not():
    cmd = {"id": str(uuid.uuid4()), "device_id": DEVICE, "cmd": "add_minutes", "minutes": 15, "until": None,
           "issued_at": "2026-11-27T09:00:00Z", "expires_at": "2026-11-27T09:05:00Z"}
    signed = server_signing.sign_command(cmd, KEY)
    assert agent_policy.verify_signature(signed, KEY, "sig")
    bad = dict(signed, minutes=240)
    assert not agent_policy.verify_signature(bad, KEY, "sig")


def test_agent_and_server_sign_identically():
    """Golden-vector guard: same input, same bytes, from both implementations."""
    p = server_policy()
    body = {k: v for k, v in p.items() if k != "hmac"}
    assert agent_policy.sign(body, KEY) == p["hmac"]


# ---------------------------------------------------------------- agent -> server
def _engine_with_ids(tmp, t, policy_over=None):
    eng, plat = H.make_engine(Path(tmp), t, policy_over, mode="server")
    return eng, plat


def _as_server_event(ev: dict, device_id=DEVICE, child_id=CHILD) -> ServerEvent:
    return ServerEvent(**dict(ev, device_id=device_id, child_id=child_id))


def test_every_event_the_agent_emits_is_accepted_by_the_server_schema():
    """Drive the real engine through many situations; every event in the outbox must be valid for the server (7 fields, subject rules)."""
    with tempfile.TemporaryDirectory() as tmp:
        t = H.FakeTime()
        eng, plat = _engine_with_ids(tmp, t, {"quota": {"weekday_minutes": 5, "weekend_minutes": 5}, "version": 1})
        H.run_ticks(eng, t, 400)                                          # quota warnings (1 min), lock
        eng.emit("domain_query", "www.example.org")
        eng.emit("blocked_domain", "tiktok.example")
        eng.emit("app_start", "Minecraft"); eng.emit("app_stop", "Minecraft", 120); eng.emit("blocked_app", "badgame.exe")
        eng.emit("unlock_request", "more_time", 600); eng.emit("unlock_request", "domain:khanacademy.org")
        t.set_wall(t.wall - 3 * 3600); H.run_ticks(eng, t, 3)             # tamper: clock_backward
        eng.server_time(t.wall + 3600, 0.1)                               # tamper: server_time_mismatch
        events = []
        while True:
            b = eng.store.next_batch(1000)
            if not b:
                break
            events += b[1]
            eng.store.ack_batch(b[0])
    assert len(events) >= 8
    kinds = {e["type"] for e in events}
    assert {"agent_state", "quota_warning", "locked", "tamper", "domain_query", "blocked_domain"} <= kinds, kinds
    for e in events:
        assert set(e) == {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
        _as_server_event(e)                                               # raises pydantic.ValidationError on any mismatch
    EventBatch(batch_id=str(uuid.uuid4()), events=[_as_server_event(e) for e in events[:500]])


def test_every_subject_form_in_the_agent_source_is_valid_for_the_server():
    """Static list of the subject FORMS the agent can emit (from engine.py / runtime.py / app_control.py) - each must pass."""
    forms = [("agent_state", s) for s in ("start", "stop", "uninstall", "offline_expired", "offline_recovered")]
    forms += [("tamper", s) for s in ("service_killed", "policy_rejected", "tray_missing", "dns_changed", "clock_backward",
                                      "clock_forward", "server_time_mismatch")]
    forms += [("quota_warning", s) for s in ("10", "5", "1", "schedule:10", "schedule:1")]
    forms += [("locked", s) for s in ("quota", "schedule", "parent")]
    forms += [("override_granted", s) for s in ("unlock", "add_minutes:15", "pause:120", "resume")]
    forms += [("unlock_request", "more_time"), ("unlock_request", "domain:khanacademy.org")]
    for t, s in forms:
        ev = {"ts": "2026-11-27T09:00:00Z", "device_id": DEVICE, "child_id": CHILD, "type": t, "subject": s, "duration_sec": 0, "policy_id": 1}
        ServerEvent(**ev)


def test_heartbeat_body_from_every_agent_state_is_valid_for_the_server():
    with tempfile.TemporaryDirectory() as tmp:
        t = H.FakeTime()
        eng, plat = _engine_with_ids(tmp, t, {"quota": {"weekday_minutes": 2, "weekend_minutes": 2}})
        bodies = [eng.heartbeat_body()]
        H.run_ticks(eng, t, 200)                                           # locked_quota
        bodies.append(eng.heartbeat_body())
        ok, _ = eng.handle_command(H.make_command("c1", "pause", minutes=30, now_epoch=t.wall))
        assert ok
        H.run_ticks(eng, t, 2)
        bodies.append(eng.heartbeat_body())
        eng.handle_command(H.make_command("c2", "lock", now_epoch=t.wall)); eng.handle_command(H.make_command("c3", "resume", now_epoch=t.wall))
        H.run_ticks(eng, t, 3)
        bodies.append(eng.heartbeat_body())
        for b in bodies:
            HeartbeatRequest(**b)
        states = {b["state"] for b in bodies}
        assert "locked_quota" in states and "paused" in states, states


def test_enroll_request_built_by_the_agent_is_valid_for_the_server():
    sent = {}

    class Rec:
        def request(self, method, path, body=None, *a, **k):
            sent.update(method=method, path=path, body=body)
            raise ValueError("stop")                                       # we only want the request body

    with pytest.raises(ValueError):
        sync_client.enroll(Rec(), "abcd-2345")
    assert sent["path"] == "/api/v1/enroll"
    EnrollRequest(**sent["body"])
    assert sent["body"]["code"] == "ABCD2345"                              # normalised: upper-case, no dash


def test_no_event_field_can_carry_a_url_even_if_the_caller_tries():
    with tempfile.TemporaryDirectory() as tmp:
        t = H.FakeTime()
        eng, _ = _engine_with_ids(tmp, t)
        eng.emit("domain_query", "https://evil.example/path?q=secret")
        b = eng.store.next_batch(100)
        for e in b[1]:
            assert "://" not in e["subject"] and "/" not in e["subject"] and "?" not in e["subject"]
