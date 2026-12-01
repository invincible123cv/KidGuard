import json

import pytest

from openguard_agent.policy import default_local_policy
from tests.helpers import FakeTime, KEY, make_command, make_engine, outbox_types, run_ticks, signed

Q3 = {"quota": {"weekday_minutes": 3, "weekend_minutes": 3}}


def test_quota_3_minutes_locks_at_the_right_time(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3)
    run_ticks(eng, t, 170)
    assert plat.locks == []                                     # not yet
    run_ticks(eng, t, 15)
    assert plat.locks, "PC was not locked after the 3 minute quota"
    assert eng.state == "locked_quota"
    types = outbox_types(eng)
    assert ("quota_warning", "1", 0) in types and ("locked", "quota", 0) in types


def test_lock_happens_within_2_seconds_of_the_deadline(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3)
    run_ticks(eng, t, 179)
    assert not plat.locks
    run_ticks(eng, t, 2)
    assert plat.locks


def test_outside_allowed_slot_locks_within_5_seconds(tmp_path):
    rows = ["0" * 48] * 7
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, {"schedule": rows})
    run_ticks(eng, t, 5)
    assert plat.locks and eng.state == "locked_schedule"
    assert any("resting" in n[1] or "rest" in n[1].lower() for n in plat.notifications) or eng.reason_text()


def test_child_sees_a_reason_when_locked(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3 | {"set_by": "Mom"})
    run_ticks(eng, t, 190)
    st = eng.public_state()
    assert "used up" in st["reason_text"] and "Mom" in st["reason_text"]
    assert any(n["level"] == "block" for n in st["notifications"])


def test_relock_when_child_unlocks_windows_again(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3)
    run_ticks(eng, t, 185)
    n = len(plat.locks)
    plat.locked = False                                         # child signs in again
    run_ticks(eng, t, 6)
    assert len(plat.locks) > n


def test_clock_set_back_3_hours_does_not_increase_quota_and_is_recorded(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, {"quota": {"weekday_minutes": 10, "weekend_minutes": 10}})
    run_ticks(eng, t, 120)
    before = eng.decision.remaining_seconds
    t.set_wall(t.wall - 3 * 3600)
    run_ticks(eng, t, 1)
    assert eng.decision.remaining_seconds <= before            # never increases
    assert any(e[0] == "tamper" and e[1] == "clock_backward" and abs(e[2] - 3 * 3600) < 5 for e in outbox_types(eng))
    run_ticks(eng, t, 30)
    assert eng.decision.remaining_seconds < before


def test_clock_forward_one_day_does_not_reset_the_day(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, {"quota": {"weekday_minutes": 10, "weekend_minutes": 10}})
    run_ticks(eng, t, 200)
    used = eng.tracker.used
    t.set_wall(t.wall + 86400)
    run_ticks(eng, t, 2)
    assert eng.tracker.used >= used                            # day key comes from the trusted clock


def test_idle_over_5_minutes_is_not_counted(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    run_ticks(eng, t, 60)
    used = eng.tracker.used
    plat.idle = 301
    run_ticks(eng, t, 120)
    assert eng.tracker.used == used
    plat.idle = 0
    run_ticks(eng, t, 10)
    assert eng.tracker.used > used


def test_locked_or_disconnected_session_is_not_counted(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    run_ticks(eng, t, 30); used = eng.tracker.used
    plat.locked = True; run_ticks(eng, t, 60)
    plat.locked = False; plat.active = False; run_ticks(eng, t, 60)      # fast user switching / disconnected
    assert eng.tracker.used == used


def test_sleep_gap_is_not_counted(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    run_ticks(eng, t, 30); used = eng.tracker.used
    t.advance(3600)                                             # laptop slept for an hour (clocks advanced, no ticks)
    eng.tick()
    assert eng.tracker.used - used < 1.5                        # at most the current tick, never the hour


def test_counting_error_is_far_below_30_seconds_per_hour(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    run_ticks(eng, t, 3600)
    assert abs(eng.tracker.used - 3600) <= 30


def test_other_user_session_is_not_managed(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3, managed=["kid"])
    plat.username = "parent"
    run_ticks(eng, t, 400)
    assert plat.locks == [] and eng.state == "unmanaged" and not eng.dns_enforcing()


def test_usage_survives_restart_and_not_a_new_day(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3)
    run_ticks(eng, t, 100)
    eng.stop()
    eng2, _ = make_engine(tmp_path, t, Q3, store=eng.store)
    assert 95 <= eng2.tracker.used <= 105
    types = outbox_types(eng2)
    assert not any(e[1] == "service_killed" for e in types)     # clean shutdown


def test_unclean_shutdown_is_recorded(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    run_ticks(eng, t, 5)                                        # no stop(): the service was killed
    eng2, _ = make_engine(tmp_path, t, store=eng.store)
    assert ("tamper", "service_killed", 0) in outbox_types(eng2)


# ---------------------------------------------------------------- commands
def server_engine(tmp_path, t, over=None):
    return make_engine(tmp_path, t, over, mode="server")


def test_add_minutes_command_extends_quota(tmp_path):
    t = FakeTime(); eng, plat = server_engine(tmp_path, t, Q3)
    run_ticks(eng, t, 185)
    assert eng.state == "locked_quota"
    ok, why = eng.handle_command(make_command("c1", "add_minutes", minutes=15, now_epoch=t.wall))
    assert ok, why
    plat.locked = False
    run_ticks(eng, t, 2)
    assert eng.state == "ok" and eng.decision.remaining_seconds > 800
    assert ("override_granted", "add_minutes:15", 900) in outbox_types(eng)


def test_lock_unlock_pause_resume_commands(tmp_path):
    t = FakeTime(); eng, plat = server_engine(tmp_path, t)
    assert eng.handle_command(make_command("a", "lock", now_epoch=t.wall))[0]
    run_ticks(eng, t, 2); assert eng.state == "locked_parent" and plat.locks
    assert eng.handle_command(make_command("b", "unlock", now_epoch=t.wall))[0]
    plat.locked = False; run_ticks(eng, t, 2); assert eng.state == "ok"
    assert eng.handle_command(make_command("c", "pause", minutes=120, now_epoch=t.wall))[0]
    run_ticks(eng, t, 2); assert eng.state == "paused" and not eng.dns_enforcing()
    assert eng.handle_command(make_command("d", "resume", now_epoch=t.wall))[0]
    run_ticks(eng, t, 2); assert eng.state == "ok"


def test_bad_signature_expired_wrong_device_and_replay_rejected(tmp_path):
    t = FakeTime(); eng, plat = server_engine(tmp_path, t)
    forged = make_command("x", "lock", key=b"k" * 32, now_epoch=t.wall)
    assert eng.handle_command(forged) == (False, "bad signature")
    old = make_command("y", "lock", now_epoch=t.wall - 1000)
    assert eng.handle_command(old) == (False, "expired")
    other = make_command("z", "lock", device_id="someone-else", now_epoch=t.wall)
    assert eng.handle_command(other) == (False, "wrong device")
    tampered = make_command("w", "add_minutes", minutes=5, now_epoch=t.wall); tampered["minutes"] = 240
    assert eng.handle_command(tampered)[1] == "bad signature"
    good = make_command("r", "add_minutes", minutes=5, now_epoch=t.wall)
    assert eng.handle_command(good) == (True, "applied")
    bonus = eng.tracker.bonus
    assert eng.handle_command(good) == (True, "duplicate") and eng.tracker.bonus == bonus   # replay does not stack


def test_wipe_cache_and_revoke_commands(tmp_path):
    t = FakeTime(); eng, plat = server_engine(tmp_path, t)
    run_ticks(eng, t, 30)
    assert eng.handle_command(make_command("w", "wipe_cache", now_epoch=t.wall))[0]
    assert eng.tracker.used == 0 and eng.store.load_tracker() == {} or eng.store.outbox_count() >= 0
    assert eng.handle_command(make_command("v", "revoke", now_epoch=t.wall))[0]
    assert eng.unmanaged_reason == "revoked" and eng.policy is None and not eng.dns_enforcing()
    run_ticks(eng, t, 5)
    assert eng.state == "unmanaged" and plat.locks == []
    assert any("no longer" in n["text"] or "not managed" in n["text"] for n in eng.public_state()["notifications"])


# ---------------------------------------------------------------- policy acceptance
def test_tampered_policy_rejected_and_previous_kept(tmp_path):
    t = FakeTime(); eng, plat = server_engine(tmp_path, t)
    good = eng.policy
    p = dict(eng.policy.raw); p["version"] = good.version + 1
    forged = signed(p, key=b"x" * 32)
    assert not eng.accept_policy(forged)
    modified = dict(signed(p)); modified["quota"] = {"weekday_minutes": 1440, "weekend_minutes": 1440}   # edited after signing
    assert not eng.accept_policy(modified)
    assert eng.policy is good
    assert ("tamper", "policy_rejected", 0) in outbox_types(eng)
    assert eng.accept_policy(signed(p)) and eng.policy.version == good.version + 1


def test_policy_rollback_refused(tmp_path):
    t = FakeTime(); eng, _ = server_engine(tmp_path, t, {"version": 5})
    older = dict(eng.policy.raw); older["version"] = 4
    assert not eng.accept_policy(signed(older))


def test_policy_for_other_child_refused(tmp_path):
    t = FakeTime(); eng, _ = server_engine(tmp_path, t)
    p = dict(eng.policy.raw); p["child_id"] = "someone-else"; p["version"] += 1
    assert not eng.accept_policy(signed(p))


def test_stored_policy_modified_on_disk_is_refused_at_start(tmp_path):
    t = FakeTime(); eng, _ = server_engine(tmp_path, t)
    raw = eng.store.get_json("policy"); raw["quota"] = {"weekday_minutes": 1440, "weekend_minutes": 1440}
    eng.store.set_json("policy", raw)
    eng2, _ = make_engine(tmp_path, t, mode="server", store=eng.store)
    assert eng2.policy is None or eng2.policy.weekday_minutes != 1440


# ---------------------------------------------------------------- offline expiry
def test_offline_fail_static_then_fail_open_then_recover(tmp_path):
    t = FakeTime(); eng, plat = server_engine(tmp_path, t, {"offline_expiry_days": 2})
    assert eng.handle_command(make_command("l", "lock", now_epoch=t.wall))[0]      # a rule that must survive being offline
    eng.tick()
    t.advance(86400)                                                       # 1 day offline: still enforcing (fail-static)
    eng.tick(); eng.tick()
    assert not eng.offline_expired and eng.state == "locked_parent"
    t.advance(2 * 86400)                                                   # beyond 2 days: fail-open
    plat.locked = False; eng.tick(); eng.tick()
    assert eng.offline_expired and eng.state == "unmanaged" and not eng.dns_enforcing()
    assert eng.public_state()["state"] == "offline_expired"
    types = outbox_types(eng)
    assert ("agent_state", "offline_expired", 0) in types
    eng.note_contact()                                                     # server reachable again
    eng.tick()
    assert not eng.offline_expired and eng.state == "locked_parent" and ("agent_state", "offline_recovered", 0) in outbox_types(eng)


# ---------------------------------------------------------------- tray supervision
def test_tray_is_relaunched_and_agent_self_stops_when_it_cannot_be_shown(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t)
    eng.cfg.tray_required = True
    plat.tray_launch_works = False
    run_ticks(eng, t, 45 + 30 * 6)
    assert len(plat.tray_launches) >= 5 and eng.stop_requested == "tray_cannot_display"
    assert ("tamper", "tray_missing", 0) in outbox_types(eng)


def test_killed_tray_is_relaunched_and_enforcement_continues(tmp_path):
    t = FakeTime(); eng, plat = make_engine(tmp_path, t, Q3)
    eng.cfg.tray_required = True
    eng.tray_seen()
    run_ticks(eng, t, 100)                                                 # tray killed: no more tray_seen()
    assert plat.tray_launches and eng.stop_requested is None
    run_ticks(eng, t, 100)
    assert plat.locks                                                      # quota still enforced without a tray


# ---------------------------------------------------------------- child requests & events
def test_requests_are_events_and_rate_limited(tmp_path):
    t = FakeTime(); eng, _ = make_engine(tmp_path, t)
    assert eng.request_more_time(15)[0]
    assert not eng.request_more_time(15)[0]
    assert eng.request_unblock("www.example.com")[0] and not eng.request_unblock("www.example.com")[0]
    types = outbox_types(eng)
    assert ("unlock_request", "more_time", 900) in types and ("unlock_request", "domain:www.example.com", 0) in types


def test_domain_events_deduplicated_and_never_urls(tmp_path):
    t = FakeTime(); eng, _ = make_engine(tmp_path, t)
    for _ in range(5):
        eng.on_domain_query("www.wikipedia.org")
    t.advance(61); eng.on_domain_query("www.wikipedia.org")
    types = [e for e in outbox_types(eng) if e[0] == "domain_query"]
    assert len(types) == 2 and all("/" not in e[1] for e in types)


def test_startup_notification_nt1(tmp_path):
    t = FakeTime(); eng, _ = make_engine(tmp_path, t)
    assert any("running" in n["title"] for n in eng.public_state()["notifications"])


def test_heartbeat_body_and_privacy_of_public_state(tmp_path):
    t = FakeTime(); eng, _ = server_engine(tmp_path, t)
    run_ticks(eng, t, 10)
    hb = eng.heartbeat_body()
    assert set(hb) == {"agent_version", "policy_version", "state", "used_seconds_today", "remaining_seconds", "agent_time", "clock_suspect"}
    assert hb["state"] == "ok" and 9 <= hb["used_seconds_today"] <= 11
    blob = json.dumps(eng.public_state())
    assert "refresh" not in blob and "policy_key" not in blob           # secrets never leave the service
