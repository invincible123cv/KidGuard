import uuid
from datetime import timedelta

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")
pytest.importorskip("httpx")

from openguard_server import signing  # noqa: E402


def _db(app):
    return app.state.session_factory()


def test_pairing_code_is_hashed_single_use_and_expires(client, parent, kid, app):
    code = parent.pairing_code(kid["id"])
    from openguard_server.models import EnrollmentCode
    with _db(app) as db:
        rows = db.query(EnrollmentCode).all()
        assert len(rows) == 1 and code not in (rows[0].code_hash, rows[0].id) and len(rows[0].code_hash) == 64
    body = {"code": code, "fingerprint": "f" * 16, "hostname": "PC", "os": "Win", "agent_version": "1.0.0"}
    assert client.post("/api/v1/enroll", json=body).status_code == 200
    again = client.post("/api/v1/enroll", json=body)
    assert again.status_code == 400 and again.json()["error"] == "invalid_code"        # single use
    # expiry
    code2 = parent.pairing_code(kid["id"])
    from openguard_server.timeutil import utcnow
    with _db(app) as db:
        for r in db.query(EnrollmentCode).filter(EnrollmentCode.used_at.is_(None)):
            r.expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    r = client.post("/api/v1/enroll", json={**body, "code": code2})
    assert r.status_code == 410 and r.json()["error"] == "code_expired"
    assert client.post("/api/v1/enroll", json={**body, "code": "NOTACODE"}).status_code == 400


def test_enroll_returns_signed_policy_and_records_consent_in_audit(client, parent, kid, agent):
    assert signing.verify_policy(agent.d["policy"], agent.key)
    assert agent.d["policy"]["child_id"] == kid["id"] and agent.d["heartbeat_interval"] == 60
    audit = client.get(f"/api/v1/parent/children/{kid['id']}/audit").json()
    consent = [a for a in audit if a["action"] == "device.enroll"]
    assert consent and consent[0]["new_value"]["consent_given_by"] == parent.email and consent[0]["ip"]


def test_heartbeat_policy_304_then_200_after_parent_edit(client, parent, kid, agent):
    hb = agent.heartbeat().json()
    assert hb["policy_version"] == 1 and hb["commands"] == [] and "server_time" in hb
    r = client.get("/api/v1/policy", headers={**agent.h, "If-None-Match": '"1"'})
    assert r.status_code == 304
    # parent edits the policy -> version 2, device is told, signature valid
    p = client.get(f"/api/v1/parent/children/{kid['id']}/policy").json()
    for k in ("version", "child_id", "issued_at", "set_by"):
        p.pop(k)
    p["quota"]["weekday_minutes"] = 90
    assert client.put(f"/api/v1/parent/children/{kid['id']}/policy", json=p, headers=parent.h).json()["version"] == 2
    hb2 = agent.heartbeat().json()
    assert hb2["policy_version"] == 2
    cmd = [c for c in hb2["commands"] if c["cmd"] == "policy_changed"][0]
    assert signing.verify_command(cmd, agent.key) and cmd["device_id"] == agent.device_id
    r = client.get("/api/v1/policy", headers={**agent.h, "If-None-Match": '"1"'})
    assert r.status_code == 200 and r.headers["etag"] == '"2"'
    pol = r.json()
    assert pol["version"] == 2 and pol["quota"]["weekday_minutes"] == 90 and signing.verify_policy(pol, agent.key)
    pol["quota"]["weekday_minutes"] = 1440
    assert not signing.verify_policy(pol, agent.key)                                  # tamper is detectable


def test_policy_edit_is_audited_with_old_and_new_values(client, parent, kid):
    p = client.get(f"/api/v1/parent/children/{kid['id']}/policy").json()
    for k in ("version", "child_id", "issued_at", "set_by"):
        p.pop(k)
    p["quota"]["weekday_minutes"] = 45
    client.put(f"/api/v1/parent/children/{kid['id']}/policy", json=p, headers=parent.h)
    rows = [a for a in client.get(f"/api/v1/parent/children/{kid['id']}/audit").json() if a["action"] == "policy.update"]
    assert rows[0]["old_value"]["quota"]["weekday_minutes"] == 120 and rows[0]["new_value"]["quota"]["weekday_minutes"] == 45
    assert "Weekday limit: 120 -> 45 min" in rows[0]["summary"] and rows[0]["ip"] and rows[0]["by"] == "Mom"
    bad = dict(p, quota={"weekday_minutes": 99999, "weekend_minutes": 1})
    assert client.put(f"/api/v1/parent/children/{kid['id']}/policy", json=bad, headers=parent.h).status_code == 422


def test_event_batches_are_idempotent_and_schema_is_enforced(client, kid, agent, parent):
    bid = str(uuid.uuid4())
    evs = [agent.event(), agent.event(type="domain_query", subject="wikipedia.org", duration_sec=0),
           agent.event(type="blocked_domain", subject="tiktok.com", duration_sec=0)]
    assert agent.post_events(evs, bid).json() == {"accepted": 3, "duplicate": False}
    assert agent.post_events(evs, bid).json() == {"accepted": 0, "duplicate": True}      # nothing counted twice
    apps = client.get(f"/api/v1/parent/children/{kid['id']}/reports/apps").json()
    assert apps == [{"name": "Minecraft", "seconds": 120, "sessions": 1}]
    assert client.get(f"/api/v1/parent/children/{kid['id']}/reports/blocks").json()["total"] == 1
    # schema enforcement
    assert agent.post_events([dict(agent.event(), url="https://x.example/a")]).status_code == 422
    assert agent.post_events([agent.event(subject="https://example.com/secret")]).status_code == 422
    assert agent.post_events([agent.event(duration_sec=1.5)]).status_code == 422
    assert agent.post_events([agent.event(child_id=str(uuid.uuid4()))]).status_code == 422
    assert agent.post_events([agent.event()], key=False).status_code == 400              # Idempotency-Key required
    assert client.post("/api/v1/events", json={"batch_id": bid, "events": [agent.event()]}).status_code == 401


def test_command_reaches_device_via_heartbeat_then_ack_clears_it(client, parent, kid, agent):
    r = client.post(f"/api/v1/parent/children/{kid['id']}/commands", json={"cmd": "add_minutes", "minutes": 15}, headers=parent.h)
    assert r.status_code == 201
    cmds = agent.heartbeat().json()["commands"]
    assert len(cmds) == 1 and cmds[0]["cmd"] == "add_minutes" and cmds[0]["minutes"] == 15
    assert signing.verify_command(cmds[0], agent.key)
    again = agent.heartbeat(acked_commands=[cmds[0]["id"]]).json()
    assert again["commands"] == []
    log = client.get(f"/api/v1/parent/children/{kid['id']}/commands").json()
    assert log[0]["cmd"] == "add_minutes" and log[0]["acked_after"] is not None and log[0]["sent_after"] is not None
    assert client.post(f"/api/v1/parent/children/{kid['id']}/commands", json={"cmd": "add_minutes"}, headers=parent.h).status_code == 422
    audit = client.get(f"/api/v1/parent/children/{kid['id']}/audit").json()
    assert any(a["action"] == "command.add_minutes" and "15" in a["summary"] for a in audit)


def test_pause_is_logged_for_the_child(client, parent, kid, agent):
    client.post(f"/api/v1/parent/children/{kid['id']}/commands", json={"cmd": "pause", "minutes": 120}, headers=parent.h)
    rules = client.get("/api/v1/rule-changes", headers=agent.h).json()
    assert any("paused" in r["summary"] and "120" in r["summary"] for r in rules)


def test_child_request_flow_approval_creates_command_and_notice(client, parent, kid, agent):
    agent.post_events([agent.event(type="unlock_request", subject="more_time", duration_sec=900)])
    reqs = client.get(f"/api/v1/parent/children/{kid['id']}/requests").json()
    assert len(reqs) == 1 and reqs[0]["status"] == "pending" and reqs[0]["requested_minutes"] == 15
    r = client.post(f"/api/v1/parent/requests/{reqs[0]['id']}/decision", json={"approve": True, "reply": "after homework"}, headers=parent.h)
    assert r.status_code == 200 and r.json()["status"] == "approved"
    hb = agent.heartbeat().json()
    assert [c["cmd"] for c in hb["commands"]] == ["add_minutes"] and hb["notices"] and "after homework" in hb["notices"][0]["text"]
    assert client.post(f"/api/v1/parent/requests/{reqs[0]['id']}/decision", json={"approve": False}, headers=parent.h).status_code == 409
    # 'blocked by mistake' approval allows the domain in a new policy version
    agent.post_events([agent.event(type="unlock_request", subject="domain:school-portal.example", duration_sec=0)])
    dom = [q for q in client.get(f"/api/v1/parent/children/{kid['id']}/requests?status=pending").json()][0]
    client.post(f"/api/v1/parent/requests/{dom['id']}/decision", json={"approve": True}, headers=parent.h)
    pol = client.get(f"/api/v1/parent/children/{kid['id']}/policy").json()
    assert {"domain": "school-portal.example", "action": "allow"}.items() <= pol["domain_rules"][0].items()


def test_revoked_device_gets_403_everywhere(client, parent, kid, agent):
    assert client.delete(f"/api/v1/parent/devices/{agent.device_id}", headers=parent.h).status_code == 204
    r = agent.heartbeat()
    assert r.status_code == 403 and r.json()["error"] == "device_revoked"
    r = client.post("/api/v1/token/refresh", json={"device_id": agent.device_id, "refresh_token": agent.d["refresh_token"]})
    assert r.status_code == 403 and r.json()["error"] == "device_revoked"
    assert client.get("/api/v1/policy", headers=agent.h).status_code == 403


def test_refresh_rotation_grace_and_reuse_detection(client, parent, kid, agent, app):
    old = agent.d["refresh_token"]
    r1 = client.post("/api/v1/token/refresh", json={"device_id": agent.device_id, "refresh_token": old})
    assert r1.status_code == 200 and r1.json()["refresh_token"] != old
    # a lost response -> retry with the old token within the grace window is tolerated once
    assert client.post("/api/v1/token/refresh", json={"device_id": agent.device_id, "refresh_token": old}).status_code == 200
    assert client.post("/api/v1/token/refresh", json={"device_id": agent.device_id, "refresh_token": "x" * 43}).status_code == 401
    # stale replay outside the window = theft signal -> device revoked
    from openguard_server.models import Device
    from openguard_server.timeutil import utcnow
    with _db(app) as db:
        d = db.get(Device, agent.device_id)
        d.refresh_rotated_at = utcnow() - timedelta(minutes=10)
        db.commit()
        stale = d.prev_refresh_hash
    assert stale
    # craft: present the previous token (the one the 2nd refresh retired)
    r2 = client.post("/api/v1/token/refresh", json={"device_id": agent.device_id, "refresh_token": r1.json()["refresh_token"]})
    assert r2.status_code == 403 and r2.json()["error"] == "device_revoked"


def test_expired_and_forged_access_tokens_rejected(client, agent):
    from openguard_server import security
    expired = security.make_access_token(b"t" * 32, agent.device_id, now=1000)
    assert client.post("/api/v1/heartbeat", json={}, headers={"Authorization": "Bearer " + expired}).json()["error"] == "token_expired"
    forged = security.make_access_token(b"x" * 32, agent.device_id)
    assert client.get("/api/v1/policy", headers={"Authorization": "Bearer " + forged}).status_code == 401
    assert client.get("/api/v1/policy").status_code == 401


def test_delete_all_data_clears_server_and_queues_wipe_command(client, parent, kid, agent, app):
    agent.post_events([agent.event(), agent.event(type="blocked_app", subject="Roblox", duration_sec=0)])
    agent.heartbeat(used_seconds_today=900)
    base = f"/api/v1/parent/children/{kid['id']}"
    assert client.request("DELETE", base + "/data", json={"confirm": "wrong"}, headers=parent.h).status_code == 422
    r = client.request("DELETE", base + "/data", json={"confirm": "Minh"}, headers=parent.h)
    assert r.status_code == 200 and r.json()["wipe_commands_queued"] == 1 and r.json()["deleted"]["event"] == 2
    assert client.get(base + "/reports/apps").json() == []
    assert client.get(base + "/reports/blocks").json()["total"] == 0
    from openguard_server.models import Event
    with _db(app) as db:
        assert db.query(Event).count() == 0
    cmds = agent.heartbeat().json()["commands"]
    assert [c["cmd"] for c in cmds] == ["wipe_cache"] and signing.verify_command(cmds[0], agent.key)


def test_retention_job_deletes_only_data_older_than_90_days(client, kid, agent, app):
    from openguard_server.models import DailyRollup, Event
    from openguard_server.services.retention import purge_old_data
    from openguard_server.timeutil import utcnow
    now = utcnow()
    with _db(app) as db:
        for age in (100, 91, 89, 1):
            db.add(Event(ts=now - timedelta(days=age), device_id=agent.device_id, child_id=kid["id"], type="app_stop",
                         subject=f"app{age}", duration_sec=1, policy_id=1))
            db.add(DailyRollup(child_id=kid["id"], day=(now - timedelta(days=age)).strftime("%Y-%m-%d"), type="app_stop",
                               subject=f"app{age}", count=1, seconds=1))
        db.commit()
        counts = purge_old_data(db, now=now, days=90)
        assert counts["event"] == 2 and counts["daily_rollup"] == 2
        assert sorted(e.subject for e in db.query(Event)) == ["app1", "app89"]


def test_uninstall_authorize_requires_owning_parent(client, other_client, parent, kid, agent, app):
    from conftest import register
    register(other_client, "dad@example.com", "Dad")
    body = {"email": "dad@example.com", "password": "correct horse battery"}
    assert client.post("/api/v1/agent/uninstall-authorize", json=body, headers=agent.h).status_code == 403   # not the owner
    assert client.post("/api/v1/agent/uninstall-authorize", json={**body, "password": "nope nope nope"}, headers=agent.h).status_code == 401
    ok = client.post("/api/v1/agent/uninstall-authorize", json={"email": parent.email, "password": "correct horse battery"}, headers=agent.h)
    assert ok.status_code == 200 and ok.json() == {"ok": True}
    assert agent.heartbeat().status_code == 403
    audit = client.get(f"/api/v1/parent/children/{kid['id']}/audit").json()
    assert any(a["action"] == "device.uninstall" for a in audit)


def test_websocket_pushes_command_immediately_and_records_ack(client, parent, kid, agent, app):
    with client.websocket_connect("/api/v1/ws", headers=agent.h) as ws:
        ws.send_json({"type": "ping"})
        assert ws.receive_json()["type"] == "pong"
        r = client.post(f"/api/v1/parent/children/{kid['id']}/commands", json={"cmd": "lock"}, headers=parent.h)
        assert r.status_code == 201
        msg = ws.receive_json()
        assert msg["type"] == "command" and msg["cmd"] == "lock" and msg["sent_at"] and signing.verify_command(msg, agent.key)
        ws.send_json({"type": "ack", "id": msg["id"], "applied_at": "2026-11-27T09:00:03Z"})
        ws.send_json({"type": "ping"})
        assert ws.receive_json()["type"] == "pong"                    # ack was processed before this pong
    from openguard_server.models import Command
    with _db(app) as db:
        row = db.get(Command, msg["id"])
        assert row.sent_at and row.acked_at and row.applied_at_agent
    assert agent.heartbeat().json()["commands"] == []


def test_websocket_rejects_bad_token(client, agent):
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/v1/ws", headers={"Authorization": "Bearer nonsense"}):
            pass
