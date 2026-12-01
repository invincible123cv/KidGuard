from openguard_agent.tray import strings
from openguard_agent.tray.viewmodel import new_notifications, rule_change_lines, summarize


def st(**kw):
    base = {"state": "ok", "remaining_seconds": 3725, "used_seconds": 1000, "quota_seconds": 4725, "managed_session": True,
            "set_by": "Mom", "offline": False, "clock_suspect": False, "notifications": [], "rule_changes": []}
    base.update(kw)
    return base


def test_remaining_time_and_progress():
    vm = summarize(st())
    assert vm["time"] == "1:02:05" and 0.2 < vm["progress"] < 0.22 and vm["color"] == "ok" and "Mom" in vm["footer"]


def test_warning_colour_in_last_10_minutes_and_schedule_wording():
    vm = summarize(st(remaining_seconds=300, limiting="schedule"))
    assert vm["color"] == "warn" and "schedule" in vm["headline"]


def test_blocked_state_shows_reason():
    vm = summarize(st(state="locked_quota", remaining_seconds=0, reason_text="Your screen time for today is used up."))
    assert vm["color"] == "block" and "used up" in vm["detail"]


def test_transparency_messages():
    assert "not managed" in summarize(st(unmanaged_reason="revoked"))["headline"]
    assert "paused" in summarize(st(state="paused", paused_minutes=30))["headline"]
    vm = summarize(st(offline=True, clock_suspect=True))
    assert "Not connected" in vm["footer"] and "clock was changed" in vm["footer"]
    assert summarize(st(state="offline_expired"))["can_ask"] is False


def test_unmonitored_account_hides_window():
    assert summarize(st(managed_session=False))["visible"] is False


def test_notifications_only_new_ones_and_rules_log():
    s = st(notifications=[{"id": 1}, {"id": 2}], rule_changes=[{"ts": "2026-11-27T09:00:00Z", "summary": "Quota 120 -> 90", "by": "Mom"}])
    assert [n["id"] for n in new_notifications(s, {1})] == [2]
    assert rule_change_lines(s) == ["2026-11-27 09:00  Quota 120 -> 90 - Mom"]
    assert rule_change_lines(st()) == ["No rule changes yet."]


def test_child_privacy_text_is_short_sentences_and_covers_key_facts():
    text = " ".join(t for _, t in strings.WHAT_I_RECORD)
    for must in ("apps", "website", "minutes", "type", "screen", "camera", "90 days", "parent"):
        assert must in text
    assert all(len(t.split()) <= 28 for _, t in strings.WHAT_I_RECORD)       # readable aloud to a young child
