"""Shared test helpers: simulated clocks and an engine factory."""
import base64
import json
import os
from datetime import datetime, timezone

from openguard_agent import policy as pol_mod


class FakeTime:
    """A controllable wall clock + monotonic clock pair."""
    def __init__(self, wall=1_795_600_000.0, mono=1000.0):     # 2026-11-24 ~ Tuesday, wall is UTC
        self.wall = wall
        self.mono = mono

    def advance(self, seconds):            # real time passes: both clocks move
        self.wall += seconds
        self.mono += seconds

    def set_wall(self, new_wall):          # the user changes the OS clock: only wall moves
        self.wall = new_wall

    def wall_fn(self):
        return self.wall

    def mono_fn(self):
        return self.mono


def utc(y, mo, d, h=0, mi=0, s=0):
    return datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc)


KEY = bytes(range(32))


def signed(policy_dict, key=KEY):
    d = dict(policy_dict)
    d.pop("hmac", None)
    d["hmac"] = pol_mod.sign(d, key)
    return d


def make_command(cid, cmd, device_id="dev-1", minutes=None, issued=None, expires=None, key=KEY, now_epoch=1_795_600_000.0):
    from openguard_agent.events import iso_utc
    c = {"id": cid, "device_id": device_id, "cmd": cmd, "minutes": minutes, "until": None,
         "issued_at": issued or iso_utc(now_epoch), "expires_at": expires or iso_utc(now_epoch + 300)}
    c["sig"] = pol_mod.sign(c, key, "sig")
    return c


def make_engine(tmp_path, t, policy_over=None, mode="local", username="kid", managed=None, store=None):
    """Build an Engine on simulated time with a FakePlatform.  Returns (engine, platform)."""
    from openguard_agent.clock import TrustedClock
    from openguard_agent.config import AgentConfig
    from openguard_agent.engine import Engine
    from openguard_agent.secure import SecretBox
    from openguard_agent.store import Store
    from openguard_agent.winplat import FakePlatform

    cfg = AgentConfig(mode=mode, managed_users=managed if managed is not None else [username], data_dir=str(tmp_path), tray_required=False)
    pdict = pol_mod.default_local_policy("child-1")
    pdict.update(policy_over or {})
    if mode == "local":
        (tmp_path / "policy.json").write_text(json.dumps(pdict))
    st = store or Store(tmp_path / "agent.db", SecretBox(os.urandom(32)))
    plat = FakePlatform(username)
    clock = TrustedClock(wall=t.wall_fn, mono=t.mono_fn)
    eng = Engine(cfg, st, plat, clock, mono=t.mono_fn)
    if mode == "server":
        pdict["child_id"] = "child-1"
        eng.enroll_result({"device_id": "dev-1", "child_id": "child-1", "child_name": "Kid", "access_token": "a", "refresh_token": "r",
                           "policy_key": base64.b64encode(KEY).decode(), "policy": signed(pdict)})
    eng.start()
    return eng, plat


def run_ticks(eng, t, seconds, step=1.0):
    for _ in range(int(seconds / step)):
        t.advance(step)
        eng.tick()


def outbox_types(eng):
    out = []
    while True:
        b = eng.store.next_batch(1000)
        if not b:
            return out
        out += [(e["type"], e["subject"], e["duration_sec"]) for e in b[1]]
        eng.store.ack_batch(b[0])
