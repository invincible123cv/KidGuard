from openguard_agent.clock import TrustedClock
from tests.helpers import FakeTime


def make():
    t = FakeTime()
    return t, TrustedClock(wall=t.wall_fn, mono=t.mono_fn)


def test_clock_back_3_hours_is_detected_and_trusted_time_does_not_move_back():
    t, c = make()
    t.advance(10)
    before = c.now()
    t.set_wall(t.wall - 3 * 3600)
    rec = c.observe()
    assert rec is not None and rec.kind == "clock_backward" and abs(rec.magnitude - 3 * 3600) <= 1
    assert c.suspect
    assert c.now() >= before                       # trusted time never goes backwards
    t.advance(60)
    assert abs((c.now() - before) - 60) < 1e-6     # and keeps flowing at real speed


def test_forward_jump_detected_once_not_every_tick():
    t, c = make()
    t.set_wall(t.wall + 7200)
    first = c.observe()
    assert first.kind == "clock_forward"
    for _ in range(5):
        t.advance(1)
        assert c.observe() is None                 # not spammed


def test_small_drift_is_tolerated_and_followed():
    t, c = make()
    t.advance(100)
    t.set_wall(t.wall + 2)                         # 2 s NTP step < 5 s tolerance
    assert c.observe() is None and not c.suspect


def test_creeping_clock_is_caught():
    """+4 s per second of real time stays under the tolerance each tick but is far above the slew limit."""
    t, c = make()
    caught = False
    for _ in range(30):
        t.advance(1)
        t.set_wall(t.wall + 4)
        if c.observe():
            caught = True
            break
    assert caught


def test_restore_clock_clears_suspect():
    t, c = make()
    t.set_wall(t.wall - 600)
    c.observe()
    assert c.suspect
    t.set_wall(t.wall + 600)
    c.observe()
    assert not c.suspect


def test_server_sync_reanchors_on_large_mismatch():
    t, c = make()
    rec = c.sync_server(t.wall + 1000, rtt=0.2)
    assert rec.kind == "server_time_mismatch"
    assert abs(c.now() - (t.wall + 1000.1)) < 1e-6
    assert c.sync_server(c.now() + 3, 0.1) is None  # small differences ignored


def test_persisted_last_prevents_start_in_the_past():
    t = FakeTime(wall=1000.0)
    c = TrustedClock(wall=t.wall_fn, mono=t.mono_fn, persisted_last=5000.0)
    assert c.now() >= 5000.0
    assert c.observe().kind == "clock_backward"
