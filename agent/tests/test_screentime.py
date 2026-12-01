from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

from openguard_agent.policy import parse_policy, default_local_policy
from openguard_agent.screentime import UsageTracker
from openguard_agent import schedule as sch

UTC = timezone.utc


def pol(**over):
    d = default_local_policy("c")
    d.update(over)
    return parse_policy(d)


def run(tr, p, start, seconds, active=True, step=1):
    """Simulate `seconds` of active use second by second; returns (decision, elapsed, all warnings)."""
    warnings, dec, t = [], None, start
    for i in range(seconds):
        dec = tr.evaluate(p, t, t.timestamp(), active)
        warnings += dec.warnings
        if dec.lock:
            return dec, i, warnings
        tr.add_usage(step)
        t += timedelta(seconds=step)
    return tr.evaluate(p, t, t.timestamp(), active), seconds, warnings


def test_three_minute_quota_locks_at_the_right_time():
    p = pol(quota={"weekday_minutes": 3, "weekend_minutes": 3})
    tr = UsageTracker()
    dec, elapsed, warns = run(tr, p, datetime(2026, 11, 25, 10, 0, tzinfo=UTC), 400)   # a Wednesday
    assert dec.state == "locked_quota" and dec.lock
    assert elapsed == 180                        # exactly 3 minutes of counted use
    assert [w[1] for w in warns] == [1]          # only the 1-minute warning (quota < 5 min from the start)


def test_warnings_at_10_5_1_minutes():
    p = pol(quota={"weekday_minutes": 12, "weekend_minutes": 12})
    tr = UsageTracker()
    dec, elapsed, warns = run(tr, p, datetime(2026, 11, 25, 10, 0, tzinfo=UTC), 800)
    assert [w[1] for w in warns] == [10, 5, 1] and all(w[0] == "quota" for w in warns)


def test_weekday_vs_weekend_quota():
    p = pol(quota={"weekday_minutes": 60, "weekend_minutes": 180})
    tr = UsageTracker()
    assert tr.evaluate(p, datetime(2026, 11, 27, 10, tzinfo=UTC), 0).quota_seconds == 3600     # Friday
    assert tr.evaluate(p, datetime(2026, 11, 28, 10, tzinfo=UTC), 0).quota_seconds == 10800    # Saturday (new day, resets)


def test_idle_or_locked_time_is_not_counted_by_caller_contract():
    """The engine only calls add_usage while active; verify evaluate() with active=False emits no warnings."""
    p = pol(quota={"weekday_minutes": 2, "weekend_minutes": 2})
    tr = UsageTracker()
    d = tr.evaluate(p, datetime(2026, 11, 25, 10, tzinfo=UTC), 0, active=False)
    assert d.warnings == [] and d.used_seconds == 0


def test_schedule_blocks_within_slot_and_reports_next_allowed():
    rows = ["0" * 14 + "1" * 28 + "0" * 6] * 7          # allowed 07:00-21:00
    p = pol(schedule=rows)
    tr = UsageTracker()
    d = tr.evaluate(p, datetime(2026, 11, 25, 21, 0, tzinfo=UTC), 0)
    assert d.state == "locked_schedule" and d.lock
    assert d.next_allowed_local.hour == 7
    d2 = tr.evaluate(p, datetime(2026, 11, 25, 20, 59, 30, tzinfo=UTC), 0)
    assert d2.state == "ok" and d2.limiting == "schedule" and 29 <= d2.remaining_seconds <= 31


def test_schedule_warnings_before_slot_end():
    rows = ["0" * 14 + "1" * 28 + "0" * 6] * 7
    p = pol(schedule=rows)
    tr = UsageTracker()
    t = datetime(2026, 11, 25, 20, 49, 0, tzinfo=UTC)
    dec, elapsed, warns = run(tr, p, t, 800)
    assert warns == [("schedule", 10), ("schedule", 5), ("schedule", 1)]
    assert dec.state == "locked_schedule" and elapsed == 660


def test_midnight_rollover_resets_usage():
    p = pol(quota={"weekday_minutes": 10, "weekend_minutes": 10})
    tr = UsageTracker()
    t = datetime(2026, 11, 25, 23, 59, 0, tzinfo=UTC)
    tr.evaluate(p, t, 0); tr.add_usage(500)
    assert tr.evaluate(p, t, 0).used_seconds == 500
    d = tr.evaluate(p, t + timedelta(minutes=2), 0)         # 00:01 next day
    assert d.used_seconds == 0 and d.remaining_seconds == 600


def test_daylight_saving_day_midnight_and_slots():
    ny = ZoneInfo("America/New_York")
    p = pol(timezone="America/New_York", schedule=["1" * 48] * 7)
    tr = UsageTracker()
    before = datetime(2026, 3, 8, 1, 30, tzinfo=ny)         # DST starts at 02:00 on 2026-03-08
    tr.evaluate(p, before, 0)
    after = datetime(2026, 3, 9, 0, 5, tzinfo=ny)
    tr.add_usage(100)
    assert tr.evaluate(p, after, 0).used_seconds == 0
    rows = ["1" * 48] * 7
    rows[6] = "1" * 4 + "0" * 44                           # Sunday blocked from 02:00
    secs = sch.seconds_until_block(rows, datetime(2026, 3, 8, 1, 30, tzinfo=ny))
    assert 1790 <= secs <= 1810 or secs == 1800.0          # wall-clock 02:00 after 30 real minutes (gap handled)


def test_add_minutes_gives_bonus_and_schedule_override():
    rows = ["1" * 20 + "0" * 28] * 7                       # blocked from 10:00
    p = pol(schedule=rows, quota={"weekday_minutes": 600, "weekend_minutes": 600})
    tr = UsageTracker()
    t = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
    assert tr.evaluate(p, t, 0).state == "locked_schedule"
    tr.add_minutes(15, slot_allowed=False)
    d = tr.evaluate(p, t, 0)
    assert d.state == "ok" and d.remaining_seconds == 900
    dec, elapsed, _ = run(tr, p, t, 2000)
    assert elapsed == 900 and dec.state == "locked_schedule"


def test_add_minutes_after_quota_exhausted_and_warning_rearm():
    p = pol(quota={"weekday_minutes": 2, "weekend_minutes": 2})
    tr = UsageTracker()
    t = datetime(2026, 11, 25, 10, tzinfo=UTC)
    dec, _, _ = run(tr, p, t, 500)
    assert dec.state == "locked_quota"
    tr.add_minutes(15, slot_allowed=True)
    assert tr.evaluate(p, t, 0).remaining_seconds == 900
    dec, elapsed, warns = run(tr, p, t, 2000)
    assert elapsed == 900 and [w[1] for w in warns] == [10, 5, 1]    # warnings fire again for the new deadline


def test_pause_and_parent_lock_and_persistence():
    p = pol()
    tr = UsageTracker()
    t = datetime(2026, 11, 25, 10, tzinfo=UTC)
    tr.pause(t.timestamp(), 120)
    assert tr.evaluate(p, t, t.timestamp()).state == "paused"
    assert tr.evaluate(p, t + timedelta(hours=3), (t + timedelta(hours=3)).timestamp()).state == "ok"
    tr.parent_lock = True
    tr2 = UsageTracker(tr.to_state())
    assert tr2.evaluate(p, t, t.timestamp()).state == "locked_parent"


def test_group_budget_counters_are_independent():
    p = pol(app_budgets=[{"group": "games", "minutes": 45}])
    tr = UsageTracker()
    tr.roll_day(datetime(2026, 11, 25, tzinfo=UTC))
    tr.add_group_usage("games", 45 * 60 - 10)
    assert tr.group_remaining(p, "games") == 10
    assert tr.group_remaining(p, "education") is None
