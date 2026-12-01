"""Agent configuration: paths and constants.

Nothing secret lives here.  Secrets (tokens, policy key) are in the store, encrypted (see secure.py).
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

IS_WINDOWS = sys.platform.startswith("win")

# ---- timing constants (documented in docs/protocol.md) -------------------------------------
TICK_SECONDS = 1.0               # engine loop period -> lock happens within ~1-2 s of the deadline (limit: 5 s)
IDLE_LIMIT_SECONDS = 300         # no input for > 5 minutes => time is not counted
MAX_TICK_DELTA = 5.0             # a gap larger than this between ticks (sleep/hibernate/suspend) is never counted
WARNING_MARKS_SECONDS = (600, 300, 60)   # 10, 5 and 1 minute before lock; the 1-minute mark is the 60 s grace period
CLOCK_TOLERANCE_SECONDS = 5.0    # OS clock vs trusted clock
SERVER_DRIFT_SECONDS = 120.0     # trusted clock vs server clock
HEARTBEAT_SECONDS = 60
RELOCK_MIN_INTERVAL = 5.0
DOMAIN_LOG_DEDUP_SECONDS = 60
DEFAULT_IPC_PORT = 47653
DEFAULT_OFFLINE_EXPIRY_DAYS = 14


def default_data_dir() -> Path:
    env = os.environ.get("OPENGUARD_DATA_DIR")
    if env:
        return Path(env)
    if IS_WINDOWS:
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "OpenGuardKids"
    return Path.home() / ".openguard-kids"


@dataclass
class AgentConfig:
    """Installation-time settings, stored in config.json (admin-writable only)."""
    mode: str = "server"                    # "server" (enrolled) | "local" (hand-written policy.json only)
    server_url: str = ""                    # https://host:8443
    server_pin: str = ""                    # sha256:<hex>  (certificate pin); "" only with trust_on_first_use
    trust_on_first_use: bool = False
    managed_users: List[str] = field(default_factory=list)   # Windows user names the rules apply to ([] = every non-admin)
    dns_listen: str = "127.0.0.1"
    dns_port: int = 53
    dns_upstream: List[str] = field(default_factory=list)    # [] = use the resolvers that were configured before we changed DNS
    manage_system_dns: bool = True          # set/restore the adapters' DNS (disable for dev)
    blockpage_port: int = 80
    ipc_port: int = DEFAULT_IPC_PORT
    tray_required: bool = True
    tray_command: List[str] = field(default_factory=list)   # how the service relaunches the tray in the child's session
    log_domain_queries: bool = True
    data_dir: str = ""

    @classmethod
    def load(cls, data_dir: Optional[Path] = None) -> "AgentConfig":
        d = Path(data_dir) if data_dir else default_data_dir()
        p = d / "config.json"
        cfg = cls()
        if p.exists():
            raw = json.loads(p.read_text(encoding="utf-8"))
            for k, v in raw.items():
                if hasattr(cfg, k):
                    setattr(cfg, k, v)
        cfg.data_dir = str(d)
        return cfg

    def save(self) -> None:
        d = Path(self.data_dir or default_data_dir())
        d.mkdir(parents=True, exist_ok=True)
        (d / "config.json").write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")

    @property
    def path(self) -> Path:
        return Path(self.data_dir or default_data_dir())
