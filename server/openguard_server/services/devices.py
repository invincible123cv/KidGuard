"""Pairing codes, enrollment, token refresh/rotation, revocation, heartbeat bookkeeping."""
from __future__ import annotations

import base64
import secrets
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import crypto, security
from ..config import Settings
from ..errors import ApiError
from ..models import Child, Device, EnrollmentCode, Parent, RevokedToken, UsageDay
from ..schemas_core import EnrollRequest, HeartbeatRequest
from ..timeutil import local_day, parse_iso, to_iso, utcnow
from .audit import write_audit
from .policy_service import latest_policy_row, policy_content, signed_policy_for

REFRESH_REPLAY_GRACE = timedelta(seconds=120)
MAX_ACTIVE_CODES = 5


# ------------------------------------------------------------- pairing codes --
def create_pairing_code(db: Session, settings: Settings, *, parent: Parent, child: Child, ip: str) -> tuple[str, EnrollmentCode]:
    """Returns the plain code (shown once) and the stored row (hash only). Caller commits."""
    now = utcnow()
    active = db.scalars(select(EnrollmentCode).where(
        EnrollmentCode.child_id == child.id, EnrollmentCode.used_at.is_(None),
        EnrollmentCode.expires_at > now).order_by(EnrollmentCode.created_at)).all()
    for old in active[: max(0, len(active) - (MAX_ACTIVE_CODES - 1))]:
        old.expires_at = now                      # keep at most 5 live codes per child
    code = security.generate_pairing_code()
    row = EnrollmentCode(child_id=child.id, created_by=parent.id,
                         code_hash=security.hash_pairing_code(code, settings.pepper),
                         created_at=now, expires_at=now + timedelta(minutes=security.PAIRING_TTL_MINUTES))
    db.add(row)
    write_audit(db, actor=parent, ip=ip, action="device.pairing_code", child_id=child.id,
                target_type="child", target_id=child.id, summary="Pairing code created", visible_to_child=False)
    return code, row


# ----------------------------------------------------------------- enrollment --
def enroll_device(db: Session, settings: Settings, req: EnrollRequest, ip: str) -> dict:
    code = security.normalize_pairing_code(req.code)
    if code is None:
        raise ApiError(400, "invalid_code", "invalid pairing code")
    now = utcnow()
    code_hash = security.hash_pairing_code(code, settings.pepper)
    row = db.scalars(select(EnrollmentCode).where(EnrollmentCode.code_hash == code_hash)).first()
    if row is None or row.used_at is not None:
        raise ApiError(400, "invalid_code", "invalid pairing code")       # unknown and used look identical
    if row.expires_at <= now:
        raise ApiError(410, "code_expired", "pairing code expired")

    # Atomic single use: only one concurrent request can flip used_at from NULL.
    res = db.execute(update(EnrollmentCode).where(EnrollmentCode.id == row.id, EnrollmentCode.used_at.is_(None))
                     .values(used_at=now))
    if res.rowcount != 1:
        raise ApiError(400, "invalid_code", "invalid pairing code")

    child = db.get(Child, row.child_id)
    parent = db.get(Parent, row.created_by)
    if child is None or parent is None:
        raise ApiError(400, "invalid_code", "invalid pairing code")

    # Re-installation on the same machine replaces the previous device record.
    for old in db.scalars(select(Device).where(Device.child_id == child.id, Device.fingerprint == req.fingerprint,
                                               Device.revoked_at.is_(None))):
        old.revoked_at = now
        old.refresh_hash = old.prev_refresh_hash = None

    device = Device(child_id=child.id, hostname=req.hostname, os=req.os, fingerprint=req.fingerprint,
                    agent_version=req.agent_version, enrolled_at=now, enrolled_by=parent.id, enrolled_ip=ip[:45],
                    policy_key_enc="")
    db.add(device)
    db.flush()                                  # device.id is assigned by the default factory
    policy_key = secrets.token_bytes(32)
    device.policy_key_enc = crypto.seal(settings.master_key, policy_key, crypto.device_key_aad(device.id))
    refresh = security.generate_refresh_token()
    device.refresh_hash = security.hash_token(refresh)
    device.refresh_rotated_at = now
    row.used_by_device = device.id

    # The recorded parental-consent point (Decree 13/2023): who, when, from where, for which child/device.
    write_audit(db, actor=parent, ip=ip, action="device.enroll", child_id=child.id, target_type="device",
                target_id=device.id, new={"hostname": req.hostname, "os": req.os, "agent_version": req.agent_version,
                                          "consent_given_by": parent.login},
                summary=f"Computer '{req.hostname}' was paired with the parent's consent", visible_to_child=True)
    policy = signed_policy_for(settings, db, device)
    return {
        "device_id": device.id, "child_id": child.id, "child_name": child.name,
        "access_token": security.make_access_token(settings.token_key, device.id),
        "access_expires_in": security.ACCESS_TTL_SECONDS,
        "refresh_token": refresh,
        "policy_key": base64.b64encode(policy_key).decode("ascii"),
        "server_time": to_iso(now), "heartbeat_interval": 60, "policy": policy,
    }


# -------------------------------------------------------------------- refresh --
def revoke_device(db: Session, device: Device, reason: str) -> None:
    now = utcnow()
    device.revoked_at = device.revoked_at or now
    if device.refresh_hash:
        db.add(RevokedToken(token_hash=device.refresh_hash, device_id=device.id, reason=reason, revoked_at=now))
    device.refresh_hash = device.prev_refresh_hash = None


def refresh_tokens(db: Session, settings: Settings, device_id: str, refresh_token: str) -> dict:
    """Rotate the refresh token. A stale token is tolerated once, for 120 s, so a lost response
    cannot strand an agent; replaying it later revokes the device (theft signal)."""
    now = utcnow()
    device = db.get(Device, device_id)
    presented = security.hash_token(refresh_token)
    if device is None:
        raise ApiError(401, "invalid_refresh", "invalid refresh token")
    if device.revoked_at is not None:
        raise ApiError(403, "device_revoked", "this device was removed")
    ok_current = device.refresh_hash is not None and secrets.compare_digest(device.refresh_hash, presented)
    ok_grace = (device.prev_refresh_hash is not None and secrets.compare_digest(device.prev_refresh_hash, presented)
                and device.refresh_rotated_at is not None and now - device.refresh_rotated_at <= REFRESH_REPLAY_GRACE)
    if not (ok_current or ok_grace):
        stale = device.prev_refresh_hash is not None and secrets.compare_digest(device.prev_refresh_hash, presented)
        if stale:                               # replay of an old token outside the grace window
            db.add(RevokedToken(token_hash=presented, device_id=device.id, reason="refresh_reuse", revoked_at=now))
            revoke_device(db, device, "refresh_reuse")
            write_audit(db, actor=None, ip="", action="device.token_reuse", child_id=device.child_id,
                        target_type="device", target_id=device.id, summary="Refresh token reuse detected; device revoked",
                        visible_to_child=False, actor_name="system")
            db.commit()
            raise ApiError(403, "device_revoked", "this device was removed")
        raise ApiError(401, "invalid_refresh", "invalid refresh token")
    new_refresh = security.generate_refresh_token()
    device.prev_refresh_hash = device.refresh_hash
    device.refresh_hash = security.hash_token(new_refresh)
    device.refresh_rotated_at = now
    return {"access_token": security.make_access_token(settings.token_key, device.id),
            "access_expires_in": security.ACCESS_TTL_SECONDS, "refresh_token": new_refresh}


# ------------------------------------------------------------------ heartbeat --
def record_heartbeat(db: Session, device: Device, hb: HeartbeatRequest) -> int | None:
    """Update device status + per-day usage. Returns the clock drift in seconds (agent - server)."""
    now = utcnow()
    agent_time = parse_iso(hb.agent_time)
    drift = int((agent_time - now).total_seconds())
    device.last_seen_at = now
    device.last_state = hb.state
    device.last_used_seconds = hb.used_seconds_today
    device.last_remaining_seconds = hb.remaining_seconds
    device.last_policy_version = hb.policy_version
    device.clock_suspect = hb.clock_suspect
    device.clock_drift_sec = drift
    device.agent_version = hb.agent_version[:20]

    row = latest_policy_row(db, device.child_id)
    tz = policy_content(row).get("timezone") if row else None
    day = local_day(agent_time if abs(drift) < 3600 else now, tz)
    usage = db.get(UsageDay, (device.id, day))
    if usage is None:
        db.add(UsageDay(device_id=device.id, child_id=device.child_id, day=day, used_seconds=hb.used_seconds_today))
    elif hb.used_seconds_today > usage.used_seconds:        # a counter only goes up within a day
        usage.used_seconds = hb.used_seconds_today
    return drift
