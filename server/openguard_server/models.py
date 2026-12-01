"""SQLAlchemy 2.0 models. 1 parent : n children : m devices.

Conventions
* ids are UUID strings (String(36)); stored datetimes are naive UTC;
* indexes/uniques are declared explicitly in __table_args__ so that the hand-written
  Alembic migration (migrations/versions/0001_initial.py) can match them exactly;
* the `parent` table holds every dashboard login: role 'parent' | 'child_view' | 'admin'.
  A 'child_view' row has owner_id (its parent) and child_id (the one child it may read).
  parent.child_id is deliberately NOT a foreign key (avoids a parent<->child FK cycle).
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (Boolean, DateTime, ForeignKey, Index, Integer, PrimaryKeyConstraint,
                        String, Text, UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def new_id() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Parent(Base):
    __tablename__ = "parent"
    __table_args__ = (UniqueConstraint("login", name="uq_parent_login"),
                      Index("ix_parent_owner_id", "owner_id"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    login: Mapped[str] = mapped_column(String(254))
    display_name: Mapped[str] = mapped_column(String(80))
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(16), default="parent")
    owner_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("parent.id", ondelete="CASCADE"), nullable=True)
    child_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    totp_secret_enc: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class WebSession(Base):
    """Server-side dashboard session. The primary key is SHA-256(cookie value)."""
    __tablename__ = "web_session"
    __table_args__ = (Index("ix_web_session_parent_id", "parent_id"),
                      Index("ix_web_session_expires_at", "expires_at"))

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[str] = mapped_column(String(36), ForeignKey("parent.id", ondelete="CASCADE"))
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ip: Mapped[str] = mapped_column(String(45), default="")


class Child(Base):
    __tablename__ = "child"
    __table_args__ = (Index("ix_child_parent_id", "parent_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    parent_id: Mapped[str] = mapped_column(String(36), ForeignKey("parent.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(60))
    age: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime)


class Device(Base):
    __tablename__ = "device"
    __table_args__ = (Index("ix_device_child_id", "child_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    hostname: Mapped[str] = mapped_column(String(100))
    os: Mapped[str] = mapped_column(String(100))
    fingerprint: Mapped[str] = mapped_column(String(128))
    agent_version: Mapped[str] = mapped_column(String(20), default="")
    policy_key_enc: Mapped[str] = mapped_column(String(200))        # AES-GCM sealed 32-byte HMAC key
    refresh_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    prev_refresh_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    refresh_rotated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime)
    enrolled_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    enrolled_ip: Mapped[str] = mapped_column(String(45), default="")
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_state: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    last_used_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_remaining_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_policy_version: Mapped[int] = mapped_column(Integer, default=0)
    clock_suspect: Mapped[bool] = mapped_column(Boolean, default=False)
    clock_drift_sec: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)


class Policy(Base):
    """Versioned policy content (JSON without 'hmac'; signed per device when served)."""
    __tablename__ = "policy"
    __table_args__ = (UniqueConstraint("child_id", "version", name="uq_policy_child_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    version: Mapped[int] = mapped_column(Integer)
    content_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    created_by: Mapped[str] = mapped_column(String(80), default="")


class EnrollmentCode(Base):
    __tablename__ = "enrollment_code"
    __table_args__ = (UniqueConstraint("code_hash", name="uq_enrollment_code_hash"),
                      Index("ix_enrollment_code_child_id", "child_id"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    created_by: Mapped[str] = mapped_column(String(36))
    code_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    used_by_device: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class Event(Base):
    __tablename__ = "event"
    __table_args__ = (Index("ix_event_child_ts", "child_id", "ts"),
                      Index("ix_event_child_type", "child_id", "type"),
                      Index("ix_event_ts", "ts"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("device.id", ondelete="CASCADE"))
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(24))
    subject: Mapped[str] = mapped_column(String(120))
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_id: Mapped[int] = mapped_column(Integer, default=0)


class EventBatch(Base):
    """Idempotency ledger: (device_id, batch_id) can only be processed once."""
    __tablename__ = "event_batch"
    __table_args__ = (UniqueConstraint("device_id", "batch_id", name="uq_event_batch_device_batch"),
                      Index("ix_event_batch_received_at", "received_at"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("device.id", ondelete="CASCADE"))
    batch_id: Mapped[str] = mapped_column(String(36))
    received_at: Mapped[datetime] = mapped_column(DateTime)
    event_count: Mapped[int] = mapped_column(Integer, default=0)


class DailyRollup(Base):
    """Pre-aggregated per child/day/type/subject so reports never scan raw events."""
    __tablename__ = "daily_rollup"
    __table_args__ = (PrimaryKeyConstraint("child_id", "day", "type", "subject", name="pk_daily_rollup"),
                      Index("ix_daily_rollup_child_day", "child_id", "day"))

    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    day: Mapped[str] = mapped_column(String(10))
    type: Mapped[str] = mapped_column(String(24))
    subject: Mapped[str] = mapped_column(String(120))
    count: Mapped[int] = mapped_column(Integer, default=0)
    seconds: Mapped[int] = mapped_column(Integer, default=0)


class UsageDay(Base):
    """Screen time per device per local day, from heartbeats (max value seen)."""
    __tablename__ = "usage_day"
    __table_args__ = (PrimaryKeyConstraint("device_id", "day", name="pk_usage_day"),
                      Index("ix_usage_day_child_day", "child_id", "day"))

    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("device.id", ondelete="CASCADE"))
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    day: Mapped[str] = mapped_column(String(10))
    used_seconds: Mapped[int] = mapped_column(Integer, default=0)


class Request(Base):
    """A child's ask: more time, or 'this page was blocked by mistake'."""
    __tablename__ = "request"
    __table_args__ = (Index("ix_request_child_status", "child_id", "status"),
                      Index("ix_request_created_at", "created_at"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    device_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    kind: Mapped[str] = mapped_column(String(16))            # more_time | domain
    subject: Mapped[str] = mapped_column(String(120), default="")
    requested_seconds: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(12), default="pending")   # pending|approved|denied
    created_at: Mapped[datetime] = mapped_column(DateTime)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    reply: Mapped[str] = mapped_column(String(200), default="")


class Audit(Base):
    __tablename__ = "audit"
    __table_args__ = (Index("ix_audit_child_ts", "child_id", "ts"), Index("ix_audit_ts", "ts"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime)
    actor_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    actor_name: Mapped[str] = mapped_column(String(80), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    action: Mapped[str] = mapped_column(String(40))
    child_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    target_type: Mapped[str] = mapped_column(String(24), default="")
    target_id: Mapped[str] = mapped_column(String(36), default="")
    old_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    new_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    summary: Mapped[str] = mapped_column(String(300), default="")
    visible_to_child: Mapped[bool] = mapped_column(Boolean, default=False)


class RevokedToken(Base):
    __tablename__ = "revoked_token"
    __table_args__ = (UniqueConstraint("token_hash", name="uq_revoked_token_hash"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    device_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    reason: Mapped[str] = mapped_column(String(40), default="")
    revoked_at: Mapped[datetime] = mapped_column(DateTime)


class Command(Base):
    __tablename__ = "command"
    __table_args__ = (Index("ix_command_device_acked", "device_id", "acked_at"),
                      Index("ix_command_child_issued", "child_id", "issued_at"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("device.id", ondelete="CASCADE"))
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    cmd: Mapped[str] = mapped_column(String(20))
    minutes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime)       # dashboard click (server clock)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    acked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    applied_at_agent: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)


class Notice(Base):
    """Short message for the child (parent replies). Delivered via heartbeat / WebSocket."""
    __tablename__ = "notice"
    __table_args__ = (Index("ix_notice_device_created", "device_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("device.id", ondelete="CASCADE"))
    child_id: Mapped[str] = mapped_column(String(36), ForeignKey("child.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime)
    text: Mapped[str] = mapped_column(String(300))
    deliveries: Mapped[int] = mapped_column(Integer, default=0)
