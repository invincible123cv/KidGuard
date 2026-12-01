"""Server settings. Framework-free. Secrets come from env vars or git-ignored files."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .crypto import load_secret

SERVER_DIR = Path(__file__).resolve().parents[1]          # .../server
PROJECT_ROOT = SERVER_DIR.parent                          # .../openguard-kids


def _flag(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    db_url: str = ""
    master_key: bytes = b""          # AES-GCM key for device policy keys + TOTP secrets
    token_key: bytes = b""           # HMAC key for access tokens
    pepper: bytes = b""              # HMAC key for pairing codes
    secrets_dir: Path = SERVER_DIR / ".secrets"
    templates_dir: Path = PROJECT_ROOT / "dashboard" / "templates"
    static_dir: Path = PROJECT_ROOT / "dashboard" / "static"
    data_dir: Path = PROJECT_ROOT / "data"
    cert_file: Path = PROJECT_ROOT / "certs" / "server.crt"
    key_file: Path = PROJECT_ROOT / "certs" / "server.key"
    dev_insecure_cookies: bool = False   # allow cookies over plain HTTP (local testing only)
    allow_registration: bool = True
    retention_days: int = 90
    audit_retention_days: int = 365
    session_hours: int = 12
    default_timezone: str = "Asia/Ho_Chi_Minh"
    trust_proxy: bool = False
    run_background_jobs: bool = True
    rate_limits: dict = field(default_factory=lambda: {
        "login": (10, 60), "register": (5, 600), "enroll": (10, 60), "refresh": (30, 60),
        "uninstall": (5, 300)})

    @classmethod
    def from_env(cls, **overrides) -> "Settings":
        s = cls()
        data_dir = Path(os.environ.get("OPENGUARD_DATA_DIR", SERVER_DIR / "data"))
        s.db_url = os.environ.get("OPENGUARD_DB_URL") or f"sqlite:///{(data_dir / 'openguard.db').as_posix()}"
        s.secrets_dir = Path(os.environ.get("OPENGUARD_SECRETS_DIR", s.secrets_dir))
        s.dev_insecure_cookies = _flag("OPENGUARD_DEV_INSECURE_COOKIES", False)
        s.allow_registration = _flag("OPENGUARD_ALLOW_REGISTRATION", True)
        s.trust_proxy = _flag("OPENGUARD_TRUST_PROXY", False)
        s.default_timezone = os.environ.get("OPENGUARD_DEFAULT_TZ", s.default_timezone)
        s.retention_days = int(os.environ.get("OPENGUARD_RETENTION_DAYS", s.retention_days))
        for k, v in overrides.items():
            setattr(s, k, v)
        s.load_secrets()
        return s

    def load_secrets(self) -> None:
        if not self.master_key:
            self.master_key = load_secret("master.key", "OPENGUARD_MASTER_KEY", self.secrets_dir)
        if not self.token_key:
            self.token_key = load_secret("token.key", "OPENGUARD_TOKEN_KEY", self.secrets_dir)
        if not self.pepper:
            self.pepper = load_secret("pepper.key", "OPENGUARD_PEPPER", self.secrets_dir)
