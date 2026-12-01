import os
import stat

import pytest

from openguard_agent.events import Event
from openguard_agent.secure import SecretBox, SecureError, load_or_create_key
from openguard_agent.store import Store
from openguard_agent.store import acl


def ev(i=0, **kw):
    d = dict(ts="2026-11-27T09:00:00Z", device_id="d", child_id="c", type="app_start", subject=f"App{i}", duration_sec=0, policy_id=1)
    d.update(kw)
    return Event(**d)


@pytest.fixture()
def store(tmp_path):
    key = os.urandom(32)
    s = Store(tmp_path / "agent.db", SecretBox(key))
    yield s
    s.close()


def test_secret_box_roundtrip_and_aad_binding():
    box = SecretBox(os.urandom(32))
    t = box.seal(b"refresh-token", "refresh_token")
    assert "refresh-token" not in t and box.open(t, "refresh_token") == b"refresh-token"
    with pytest.raises(SecureError):
        box.open(t, "policy_key")                         # swapped between fields
    with pytest.raises(SecureError):
        SecretBox(os.urandom(32)).open(t, "refresh_token")  # wrong key


def test_secrets_are_encrypted_in_the_database(store):
    store.set_secret("refresh_token", "SUPER-SECRET-TOKEN")
    raw = store.kv_get("secret:refresh_token")
    assert "SUPER-SECRET-TOKEN" not in raw and store.get_secret("refresh_token") == "SUPER-SECRET-TOKEN"
    # the secret must not appear anywhere in the database file either
    store._db.execute("PRAGMA wal_checkpoint(FULL)")
    assert b"SUPER-SECRET-TOKEN" not in open(store.path, "rb").read()


def test_key_file_created_with_private_permissions(tmp_path):
    k1 = load_or_create_key(tmp_path, env={})
    assert len(k1) == 32 and load_or_create_key(tmp_path, env={}) == k1
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(tmp_path / "datakey.bin").st_mode) == 0o600


def test_env_key_used_when_set(tmp_path):
    import base64
    raw = os.urandom(32)
    assert load_or_create_key(tmp_path, env={"OPENGUARD_AGENT_KEY": base64.b64encode(raw).decode()}) == raw


def test_outbox_batches_are_stable_until_acked_so_nothing_is_counted_twice(store):
    for i in range(5):
        store.add_event(ev(i))
    bid1, evs1 = store.next_batch(limit=3)
    assert len(evs1) == 3
    store.add_event(ev(99))                                # new event arrives while the batch is in flight
    bid2, evs2 = store.next_batch(limit=3)
    assert bid2 == bid1 and evs2 == evs1                   # identical retry (idempotency key preserved)
    assert store.ack_batch(bid1) == 3
    bid3, evs3 = store.next_batch(limit=10)
    assert bid3 != bid1 and len(evs3) == 3                 # remaining 2 + the late one
    store.ack_batch(bid3)
    assert store.next_batch() is None and store.outbox_count() == 0


def test_outbox_rows_are_exactly_the_schema(store):
    store.add_event(ev())
    _, evs = store.next_batch()
    assert set(evs[0]) == {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}


def test_tracker_persistence_roundtrip_and_restart(tmp_path):
    s = Store(tmp_path / "a.db")
    st = {"day": "2026-11-27", "used": 123.5, "bonus": 900.0, "override_cap": None, "group_used": {"games": 60.0},
          "paused_until": 5.0, "parent_lock": True, "warned": ["quota:600"]}
    s.save_tracker(st)
    s.close()
    s2 = Store(tmp_path / "a.db")
    assert s2.load_tracker() == st
    s2.close()


def test_wipe_cache_clears_usage_and_outbox_but_keeps_credentials(store):
    store.set_secret("refresh_token", "x")
    store.set_json("policy", {"version": 3})
    store.add_event(ev())
    store.save_tracker({"day": "2026-11-27", "used": 1, "bonus": 0, "override_cap": None, "group_used": {}, "paused_until": 0, "parent_lock": False, "warned": []})
    store.replace_rule_changes([{"ts": "t", "summary": "s"}])
    store.wipe_cache()
    assert store.outbox_count() == 0 and store.load_tracker() == {} and store.rule_changes() == []
    assert store.get_secret("refresh_token") == "x" and store.get_json("policy") == {"version": 3}


def test_command_dedup_and_notices(store):
    assert not store.command_seen("c1")
    store.mark_command("c1", 1.0)
    assert store.command_seen("c1")
    assert store.add_notice("n1", "2026-01-01T00:00:00Z", "hello") and not store.add_notice("n1", "x", "again")


def test_acl_commands_use_well_known_sids_and_remove_inheritance(tmp_path):
    cmds = acl.icacls_commands(tmp_path)
    flat = [" ".join(c) for c in cmds]
    assert "/inheritance:r" in flat[0] and "S-1-5-18" in flat[0] and "S-1-5-32-544" in flat[0]
    assert "S-1-5-32-545" not in flat[0]                    # Users: nothing on the root
    pub = [f for f in flat if "S-1-5-32-545" in f]
    assert len(pub) == 1 and "RX" in pub[0] and "public" in pub[0]   # Users: read-only on public/ only
    assert all("/T" not in f for f in flat if "/inheritance:r" in f)  # never strip inheritance recursively


def test_lock_down_sets_private_mode_on_posix(tmp_path):
    if os.name == "nt":
        pytest.skip("windows uses icacls")
    d = tmp_path / "data"
    assert acl.lock_down(d) and acl.verify_locked_down(d)
