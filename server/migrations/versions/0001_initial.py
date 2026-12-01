"""initial schema

Revision ID: 0001
Revises:
Hand-written; tests/test_migration_parity.py checks it against openguard_server.models.
"""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

S = sa.String
DT = sa.DateTime


def upgrade() -> None:
    op.create_table(
        "parent",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("login", S(254), nullable=False),
        sa.Column("display_name", S(80), nullable=False),
        sa.Column("password_hash", S(512), nullable=False),
        sa.Column("role", S(16), nullable=False),
        sa.Column("owner_id", S(36), nullable=True),
        sa.Column("child_id", S(36), nullable=True),
        sa.Column("failed_logins", sa.Integer(), nullable=False),
        sa.Column("locked_until", DT(), nullable=True),
        sa.Column("totp_secret_enc", S(200), nullable=True),
        sa.Column("totp_enabled", sa.Boolean(), nullable=False),
        sa.Column("disabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", DT(), nullable=False),
        sa.Column("last_login_at", DT(), nullable=True),
        sa.ForeignKeyConstraint(["owner_id"], ["parent.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("login", name="uq_parent_login"),
    )
    op.create_index("ix_parent_owner_id", "parent", ["owner_id"])

    op.create_table(
        "web_session",
        sa.Column("id", S(64), primary_key=True),
        sa.Column("parent_id", S(36), nullable=False),
        sa.Column("csrf_token", S(64), nullable=False),
        sa.Column("created_at", DT(), nullable=False),
        sa.Column("expires_at", DT(), nullable=False),
        sa.Column("ip", S(45), nullable=False),
        sa.ForeignKeyConstraint(["parent_id"], ["parent.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_web_session_parent_id", "web_session", ["parent_id"])
    op.create_index("ix_web_session_expires_at", "web_session", ["expires_at"])

    op.create_table(
        "child",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("parent_id", S(36), nullable=False),
        sa.Column("name", S(60), nullable=False),
        sa.Column("age", sa.Integer(), nullable=True),
        sa.Column("created_at", DT(), nullable=False),
        sa.ForeignKeyConstraint(["parent_id"], ["parent.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_child_parent_id", "child", ["parent_id"])

    op.create_table(
        "device",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("hostname", S(100), nullable=False),
        sa.Column("os", S(100), nullable=False),
        sa.Column("fingerprint", S(128), nullable=False),
        sa.Column("agent_version", S(20), nullable=False),
        sa.Column("policy_key_enc", S(200), nullable=False),
        sa.Column("refresh_hash", S(64), nullable=True),
        sa.Column("prev_refresh_hash", S(64), nullable=True),
        sa.Column("refresh_rotated_at", DT(), nullable=True),
        sa.Column("enrolled_at", DT(), nullable=False),
        sa.Column("enrolled_by", S(36), nullable=True),
        sa.Column("enrolled_ip", S(45), nullable=False),
        sa.Column("revoked_at", DT(), nullable=True),
        sa.Column("last_seen_at", DT(), nullable=True),
        sa.Column("last_state", S(24), nullable=True),
        sa.Column("last_used_seconds", sa.Integer(), nullable=True),
        sa.Column("last_remaining_seconds", sa.Integer(), nullable=True),
        sa.Column("last_policy_version", sa.Integer(), nullable=False),
        sa.Column("clock_suspect", sa.Boolean(), nullable=False),
        sa.Column("clock_drift_sec", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_device_child_id", "device", ["child_id"])

    op.create_table(
        "policy",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("content_json", sa.Text(), nullable=False),
        sa.Column("created_at", DT(), nullable=False),
        sa.Column("created_by", S(80), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("child_id", "version", name="uq_policy_child_version"),
    )

    op.create_table(
        "enrollment_code",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("created_by", S(36), nullable=False),
        sa.Column("code_hash", S(64), nullable=False),
        sa.Column("created_at", DT(), nullable=False),
        sa.Column("expires_at", DT(), nullable=False),
        sa.Column("used_at", DT(), nullable=True),
        sa.Column("used_by_device", S(36), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("code_hash", name="uq_enrollment_code_hash"),
    )
    op.create_index("ix_enrollment_code_child_id", "enrollment_code", ["child_id"])

    op.create_table(
        "event",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ts", DT(), nullable=False),
        sa.Column("device_id", S(36), nullable=False),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("type", S(24), nullable=False),
        sa.Column("subject", S(120), nullable=False),
        sa.Column("duration_sec", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_event_child_ts", "event", ["child_id", "ts"])
    op.create_index("ix_event_child_type", "event", ["child_id", "type"])
    op.create_index("ix_event_ts", "event", ["ts"])

    op.create_table(
        "event_batch",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("device_id", S(36), nullable=False),
        sa.Column("batch_id", S(36), nullable=False),
        sa.Column("received_at", DT(), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("device_id", "batch_id", name="uq_event_batch_device_batch"),
    )
    op.create_index("ix_event_batch_received_at", "event_batch", ["received_at"])

    op.create_table(
        "daily_rollup",
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("day", S(10), nullable=False),
        sa.Column("type", S(24), nullable=False),
        sa.Column("subject", S(120), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("seconds", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("child_id", "day", "type", "subject", name="pk_daily_rollup"),
    )
    op.create_index("ix_daily_rollup_child_day", "daily_rollup", ["child_id", "day"])

    op.create_table(
        "usage_day",
        sa.Column("device_id", S(36), nullable=False),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("day", S(10), nullable=False),
        sa.Column("used_seconds", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("device_id", "day", name="pk_usage_day"),
    )
    op.create_index("ix_usage_day_child_day", "usage_day", ["child_id", "day"])

    op.create_table(
        "request",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("device_id", S(36), nullable=True),
        sa.Column("kind", S(16), nullable=False),
        sa.Column("subject", S(120), nullable=False),
        sa.Column("requested_seconds", sa.Integer(), nullable=False),
        sa.Column("status", S(12), nullable=False),
        sa.Column("created_at", DT(), nullable=False),
        sa.Column("decided_at", DT(), nullable=True),
        sa.Column("decided_by", S(80), nullable=True),
        sa.Column("reply", S(200), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_request_child_status", "request", ["child_id", "status"])
    op.create_index("ix_request_created_at", "request", ["created_at"])

    op.create_table(
        "audit",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ts", DT(), nullable=False),
        sa.Column("actor_id", S(36), nullable=True),
        sa.Column("actor_name", S(80), nullable=False),
        sa.Column("ip", S(45), nullable=False),
        sa.Column("action", S(40), nullable=False),
        sa.Column("child_id", S(36), nullable=True),
        sa.Column("target_type", S(24), nullable=False),
        sa.Column("target_id", S(36), nullable=False),
        sa.Column("old_value", sa.Text(), nullable=True),
        sa.Column("new_value", sa.Text(), nullable=True),
        sa.Column("summary", S(300), nullable=False),
        sa.Column("visible_to_child", sa.Boolean(), nullable=False),
    )
    op.create_index("ix_audit_child_ts", "audit", ["child_id", "ts"])
    op.create_index("ix_audit_ts", "audit", ["ts"])

    op.create_table(
        "revoked_token",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("token_hash", S(64), nullable=False),
        sa.Column("device_id", S(36), nullable=True),
        sa.Column("reason", S(40), nullable=False),
        sa.Column("revoked_at", DT(), nullable=False),
        sa.UniqueConstraint("token_hash", name="uq_revoked_token_hash"),
    )

    op.create_table(
        "command",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("device_id", S(36), nullable=False),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("cmd", S(20), nullable=False),
        sa.Column("minutes", sa.Integer(), nullable=True),
        sa.Column("issued_at", DT(), nullable=False),
        sa.Column("expires_at", DT(), nullable=False),
        sa.Column("sent_at", DT(), nullable=True),
        sa.Column("acked_at", DT(), nullable=True),
        sa.Column("applied_at_agent", DT(), nullable=True),
        sa.Column("created_by", S(80), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_command_device_acked", "command", ["device_id", "acked_at"])
    op.create_index("ix_command_child_issued", "command", ["child_id", "issued_at"])

    op.create_table(
        "notice",
        sa.Column("id", S(36), primary_key=True),
        sa.Column("device_id", S(36), nullable=False),
        sa.Column("child_id", S(36), nullable=False),
        sa.Column("created_at", DT(), nullable=False),
        sa.Column("text", S(300), nullable=False),
        sa.Column("deliveries", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["child_id"], ["child.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_notice_device_created", "notice", ["device_id", "created_at"])


def downgrade() -> None:
    for table in ("notice", "command", "revoked_token", "audit", "request", "usage_day", "daily_rollup",
                  "event_batch", "event", "enrollment_code", "policy", "device", "child", "web_session", "parent"):
        op.drop_table(table)
