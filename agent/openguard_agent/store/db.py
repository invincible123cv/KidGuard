"""SQLite store.  One connection, a lock, WAL mode, short transactions (heartbeats and the engine tick share it)."""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..events import Event, FIELDS
from ..secure import SecretBox

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS usage (day TEXT PRIMARY KEY, used_seconds REAL NOT NULL, bonus_seconds REAL NOT NULL, override_cap REAL);
CREATE TABLE IF NOT EXISTS group_usage (day TEXT NOT NULL, grp TEXT NOT NULL, seconds REAL NOT NULL, PRIMARY KEY (day, grp));
CREATE TABLE IF NOT EXISTS outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, batch_id TEXT,
    ts TEXT NOT NULL, device_id TEXT NOT NULL, child_id TEXT NOT NULL, type TEXT NOT NULL,
    subject TEXT NOT NULL, duration_sec INTEGER NOT NULL, policy_id INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_outbox_batch ON outbox(batch_id);
CREATE TABLE IF NOT EXISTS rule_changes (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, summary TEXT NOT NULL, by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS processed_commands (id TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS notices (id TEXT PRIMARY KEY, ts TEXT NOT NULL, text TEXT NOT NULL);
"""
OUTBOX_MAX = 50_000
SECRET_KEYS = {"refresh_token", "access_token", "policy_key"}


class Store:
    def __init__(self, path: Path, box: Optional[SecretBox] = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)
        self._box = box

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---------------------------------------------------------------- key/value
    def kv_get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock:
            r = self._db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return r["value"] if r else default

    def kv_set(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def kv_del(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE key=?", (key,))

    def get_json(self, key: str, default: Any = None) -> Any:
        v = self.kv_get(key)
        return json.loads(v) if v is not None else default

    def set_json(self, key: str, obj: Any) -> None:
        self.kv_set(key, json.dumps(obj, separators=(",", ":")))

    # secrets are AES-GCM sealed; the field name is the AAD so values cannot be swapped between fields
    def set_secret(self, key: str, value: str) -> None:
        if self._box is None:
            raise RuntimeError("store opened without a SecretBox")
        self.kv_set("secret:" + key, self._box.seal(value.encode("utf-8"), key))

    def get_secret(self, key: str) -> Optional[str]:
        v = self.kv_get("secret:" + key)
        if v is None or self._box is None:
            return None
        return self._box.open(v, key).decode("utf-8")

    def del_secret(self, key: str) -> None:
        self.kv_del("secret:" + key)

    # ---------------------------------------------------------------- usage tracker persistence
    def save_tracker(self, state: Dict[str, Any]) -> None:
        if not state.get("day"):                       # tracker has not seen a tick yet
            return
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.execute(
                    "INSERT INTO usage(day,used_seconds,bonus_seconds,override_cap) VALUES(?,?,?,?) "
                    "ON CONFLICT(day) DO UPDATE SET used_seconds=excluded.used_seconds, bonus_seconds=excluded.bonus_seconds, override_cap=excluded.override_cap",
                    (state["day"], state["used"], state["bonus"], state["override_cap"]))
                for g, s in state["group_used"].items():
                    self._db.execute("INSERT INTO group_usage(day,grp,seconds) VALUES(?,?,?) ON CONFLICT(day,grp) DO UPDATE SET seconds=excluded.seconds",
                                     (state["day"], g, s))
                self.set_json("tracker_flags", {"paused_until": state["paused_until"], "parent_lock": state["parent_lock"], "warned": state["warned"]})
                self._db.execute("DELETE FROM usage WHERE day < date(?, '-120 days')", (state["day"],))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def load_tracker(self) -> Dict[str, Any]:
        with self._lock:
            r = self._db.execute("SELECT * FROM usage ORDER BY day DESC LIMIT 1").fetchone()
            if not r:
                return {}
            groups = {x["grp"]: x["seconds"] for x in self._db.execute("SELECT grp, seconds FROM group_usage WHERE day=?", (r["day"],))}
        flags = self.get_json("tracker_flags", {}) or {}
        return {"day": r["day"], "used": r["used_seconds"], "bonus": r["bonus_seconds"], "override_cap": r["override_cap"],
                "group_used": groups, **flags}

    def usage_history(self, days: int = 14) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._db.execute("SELECT day, used_seconds FROM usage ORDER BY day DESC LIMIT ?", (days,)).fetchall()
        return [{"day": r["day"], "used_seconds": int(r["used_seconds"])} for r in rows]

    # ---------------------------------------------------------------- outbox (idempotent batches)
    def add_event(self, e: Event) -> int:
        e.validate()
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO outbox(ts,device_id,child_id,type,subject,duration_sec,policy_id) VALUES(?,?,?,?,?,?,?)",
                (e.ts, e.device_id, e.child_id, e.type, e.subject, e.duration_sec, e.policy_id))
            n = self._db.execute("SELECT COUNT(*) c FROM outbox").fetchone()["c"]
            if n > OUTBOX_MAX:
                self._db.execute("DELETE FROM outbox WHERE seq IN (SELECT seq FROM outbox ORDER BY seq LIMIT ?)", (n - OUTBOX_MAX,))
            return int(cur.lastrowid)

    def outbox_count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) c FROM outbox").fetchone()["c"]

    def next_batch(self, limit: int = 200) -> Optional[Tuple[str, List[Dict[str, Any]]]]:
        """Return the oldest batch.  A batch that was already assigned an id is returned UNCHANGED until it is
        acknowledged - the server deduplicates on batch_id, so a retry can never be counted twice."""
        with self._lock:
            r = self._db.execute("SELECT batch_id FROM outbox WHERE batch_id IS NOT NULL ORDER BY seq LIMIT 1").fetchone()
            if r:
                bid = r["batch_id"]
            else:
                rows = self._db.execute("SELECT seq FROM outbox ORDER BY seq LIMIT ?", (limit,)).fetchall()
                if not rows:
                    return None
                bid = str(uuid.uuid4())
                self._db.execute("UPDATE outbox SET batch_id=? WHERE seq IN (%s)" % ",".join("?" * len(rows)),
                                 [bid] + [x["seq"] for x in rows])
            evs = self._db.execute("SELECT " + ",".join(FIELDS) + " FROM outbox WHERE batch_id=? ORDER BY seq", (bid,)).fetchall()
        return bid, [dict(x) for x in evs]

    def ack_batch(self, batch_id: str) -> int:
        with self._lock:
            return self._db.execute("DELETE FROM outbox WHERE batch_id=?", (batch_id,)).rowcount

    # ---------------------------------------------------------------- rule changes (child-readable log) / notices / commands
    def replace_rule_changes(self, items: Iterable[Dict[str, Any]]) -> None:
        with self._lock:
            self._db.execute("BEGIN")
            self._db.execute("DELETE FROM rule_changes")
            for i in items:
                self._db.execute("INSERT INTO rule_changes(ts,summary,by) VALUES(?,?,?)", (str(i.get("ts", "")), str(i.get("summary", ""))[:300], str(i.get("by", ""))[:80]))
            self._db.execute("COMMIT")

    def rule_changes(self, limit: int = 50) -> List[Dict[str, str]]:
        with self._lock:
            rows = self._db.execute("SELECT ts, summary, by FROM rule_changes ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def add_notice(self, nid: str, ts: str, text: str) -> bool:
        with self._lock:
            try:
                self._db.execute("INSERT INTO notices(id,ts,text) VALUES(?,?,?)", (nid, ts, text[:300]))
                self._db.execute("DELETE FROM notices WHERE id NOT IN (SELECT id FROM notices ORDER BY ts DESC LIMIT 50)")
                return True
            except sqlite3.IntegrityError:
                return False

    def notices(self, limit: int = 20) -> List[Dict[str, str]]:
        with self._lock:
            return [dict(r) for r in self._db.execute("SELECT id, ts, text FROM notices ORDER BY ts DESC LIMIT ?", (limit,))]

    def command_seen(self, cid: str) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1 FROM processed_commands WHERE id=?", (cid,)).fetchone() is not None

    def mark_command(self, cid: str, ts: float) -> None:
        with self._lock:
            self._db.execute("INSERT OR IGNORE INTO processed_commands(id, ts) VALUES(?,?)", (cid, ts))
            self._db.execute("DELETE FROM processed_commands WHERE id NOT IN (SELECT id FROM processed_commands ORDER BY ts DESC LIMIT 500)")

    # ---------------------------------------------------------------- wipe (delete-all-data flow)
    def wipe_cache(self) -> None:
        """Remove usage history, outbox and the rule-change cache.  Credentials and the policy stay."""
        with self._lock:
            self._db.execute("BEGIN")
            for t in ("usage", "group_usage", "outbox", "rule_changes", "notices"):
                self._db.execute(f"DELETE FROM {t}")
            self._db.execute("DELETE FROM kv WHERE key IN ('tracker_flags')")
            self._db.execute("COMMIT")

    def wipe_everything(self) -> None:
        with self._lock:
            self._db.execute("BEGIN")
            for t in ("kv", "usage", "group_usage", "outbox", "rule_changes", "processed_commands", "notices"):
                self._db.execute(f"DELETE FROM {t}")
            self._db.execute("COMMIT")
