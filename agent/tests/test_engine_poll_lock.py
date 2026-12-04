"""A slow process scan (hashing executables) must never freeze requests made by the child (tray / block page)."""
import threading
import time

from helpers import FakeTime, make_engine


class SlowApps:
    def __init__(self):
        self.started = threading.Event()

    def group_active(self):
        return []

    def poll(self):
        self.started.set()
        time.sleep(1.0)          # stands for: psutil scan + SHA-256 of many executables on Windows


def test_slow_process_scan_does_not_block_child_requests(tmp_path):
    t = FakeTime()
    eng, _ = make_engine(tmp_path, t)
    eng.apps = SlowApps()
    t.advance(3)
    th = threading.Thread(target=eng.tick)
    th.start()
    assert eng.apps.started.wait(2)
    t0 = time.monotonic()
    ok, _ = eng.request_unblock("www.example.com")
    waited = time.monotonic() - t0
    th.join()
    assert ok and waited < 0.5, f"the child request waited {waited:.2f}s behind the process scan"
