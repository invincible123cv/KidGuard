"""Canonical JSON + HMAC signing of policies and commands (protocol.md §1, §4).

Framework-free. Must reproduce tests/vectors/signing_vectors.json.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping

# Exactly these seven fields are covered by a command signature. WS-only extras
# ("type", "sent_at") and the signature itself are *not* signed.
COMMAND_FIELDS = ("id", "device_id", "cmd", "minutes", "until", "issued_at", "expires_at")


def _reject_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise ValueError(f"floats are not allowed in signed objects ({path})")
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            _reject_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _reject_floats(v, f"{path}[{i}]")


def canonical(obj: Mapping[str, Any], exclude: tuple[str, ...] = ()) -> str:
    data = {k: v for k, v in obj.items() if k not in exclude}
    _reject_floats(data)
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _mac(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


# ---- policy -----------------------------------------------------------------

def policy_hmac(policy: Mapping[str, Any], key: bytes) -> str:
    return _mac(key, canonical(policy, exclude=("hmac",)))


def sign_policy(policy: Mapping[str, Any], key: bytes) -> dict[str, Any]:
    out = {k: v for k, v in policy.items() if k != "hmac"}
    out["hmac"] = policy_hmac(out, key)
    return out


def verify_policy(policy: Mapping[str, Any], key: bytes) -> bool:
    given = policy.get("hmac")
    if not isinstance(given, str):
        return False
    return hmac.compare_digest(given, policy_hmac(policy, key))


# ---- commands ---------------------------------------------------------------

def _command_core(cmd: Mapping[str, Any]) -> dict[str, Any]:
    return {f: cmd.get(f) for f in COMMAND_FIELDS}


def command_sig(cmd: Mapping[str, Any], key: bytes) -> str:
    return _mac(key, canonical(_command_core(cmd)))


def sign_command(cmd: Mapping[str, Any], key: bytes) -> dict[str, Any]:
    out = _command_core(cmd)
    out["sig"] = command_sig(out, key)
    return out


def verify_command(cmd: Mapping[str, Any], key: bytes) -> bool:
    given = cmd.get("sig")
    if not isinstance(given, str):
        return False
    return hmac.compare_digest(given, command_sig(cmd, key))
