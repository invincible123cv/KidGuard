"""Request/response models for the parent-side REST API (agent-side models live in schemas_core)."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from .schemas_core import PolicyEditable

FORBID = ConfigDict(extra="forbid")


class RegisterIn(BaseModel):
    model_config = FORBID
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=1, max_length=256)
    display_name: str = Field(min_length=1, max_length=80)


class LoginIn(BaseModel):
    model_config = FORBID
    login: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    totp: Optional[str] = Field(default=None, max_length=10)


class TotpCodeIn(BaseModel):
    model_config = FORBID
    code: str = Field(min_length=6, max_length=10)


class AccountOut(BaseModel):
    id: str
    login: str
    display_name: str
    role: str
    child_id: Optional[str] = None
    totp_enabled: bool = False


class LoginOut(BaseModel):
    account: AccountOut
    csrf_token: str


class ChildIn(BaseModel):
    model_config = FORBID
    name: str = Field(min_length=1, max_length=60)
    age: Optional[int] = Field(default=None, ge=3, le=17)


class ChildPatch(BaseModel):
    model_config = FORBID
    name: Optional[str] = Field(default=None, min_length=1, max_length=60)
    age: Optional[int] = Field(default=None, ge=3, le=17)


class ChildOut(BaseModel):
    id: str
    name: str
    age: Optional[int] = None
    device_count: int = 0
    pending_requests: int = 0


class DeviceOut(BaseModel):
    id: str
    hostname: str
    os: str
    agent_version: str
    enrolled_at: str
    last_seen_at: Optional[str] = None
    last_state: Optional[str] = None
    last_used_seconds: Optional[int] = None
    last_remaining_seconds: Optional[int] = None
    last_policy_version: int = 0
    clock_suspect: bool = False
    revoked: bool = False


class PairingOut(BaseModel):
    code: str
    expires_at: str
    server_pin: Optional[str] = None
    note: str = "Valid for 10 minutes, single use."


class ChildLoginIn(BaseModel):
    model_config = FORBID
    login: str = Field(min_length=3, max_length=60, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=256)
    display_name: Optional[str] = Field(default=None, max_length=80)


class PolicyOut(BaseModel):
    version: int
    policy: dict


class CommandIn(BaseModel):
    model_config = FORBID
    cmd: Literal["lock", "unlock", "add_minutes", "pause", "resume"]
    minutes: Optional[int] = Field(default=None, ge=1, le=240)
    device_id: Optional[str] = None


class DecisionIn(BaseModel):
    model_config = FORBID
    approve: bool
    reply: str = Field(default="", max_length=200)
    minutes: Optional[int] = Field(default=None, ge=1, le=240)


class DeleteDataIn(BaseModel):
    model_config = FORBID
    confirm: str = Field(min_length=1, max_length=60)


class PolicyPut(PolicyEditable):
    """Body for PUT .../policy: the editable fields (server adds version/child/time/set_by)."""
