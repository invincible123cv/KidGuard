import base64
import json
from pathlib import Path

import pytest

from openguard_server import crypto, signing

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "tests" / "vectors" / "signing_vectors.json").read_text())
KEY = base64.b64decode(VECTORS["key_b64"])


def test_policy_canonical_and_hmac_match_golden_vector():
    assert signing.canonical(VECTORS["policy"], exclude=("hmac",)) == VECTORS["policy_canonical"]
    assert signing.policy_hmac(VECTORS["policy"], KEY) == VECTORS["policy_hmac"]
    signed = signing.sign_policy(VECTORS["policy"], KEY)
    assert signed["hmac"] == VECTORS["policy_hmac"] and signing.verify_policy(signed, KEY)


def test_policy_tamper_and_wrong_key_rejected():
    signed = signing.sign_policy(VECTORS["policy"], KEY)
    tampered = json.loads(json.dumps(signed))
    tampered["quota"]["weekday_minutes"] = 1440
    assert not signing.verify_policy(tampered, KEY)
    assert not signing.verify_policy(signed, b"\x01" * 32)
    assert not signing.verify_policy({**signed, "hmac": 5}, KEY)


def test_command_signature_matches_golden_vector():
    assert signing.canonical(signing._command_core(VECTORS["command"])) == VECTORS["command_canonical"]
    assert signing.command_sig(VECTORS["command"], KEY) == VECTORS["command_sig"]
    signed = signing.sign_command(VECTORS["command"], KEY)
    assert signing.verify_command(signed, KEY)
    # WS-only extras are not covered by the signature
    assert signing.verify_command({**signed, "type": "command", "sent_at": "2026-11-27T09:00:01Z"}, KEY)
    assert not signing.verify_command({**signed, "minutes": 240}, KEY)


def test_floats_rejected_in_signed_objects():
    with pytest.raises(ValueError):
        signing.canonical({"a": 1.5})


def test_aes_gcm_seal_roundtrip_aad_and_tamper():
    key = b"\x07" * 32
    sealed = crypto.seal(key, b"policy-key-bytes", aad=b"device-1")
    assert crypto.unseal(key, sealed, aad=b"device-1") == b"policy-key-bytes"
    assert crypto.seal(key, b"x") != crypto.seal(key, b"x")        # random nonce
    with pytest.raises(Exception):
        crypto.unseal(key, sealed, aad=b"device-2")               # wrong AAD
    with pytest.raises(Exception):
        crypto.unseal(b"\x08" * 32, sealed, aad=b"device-1")      # wrong key
    with pytest.raises(Exception):
        crypto.unseal(key, sealed[:-2] + "AA", aad=b"device-1")   # tampered


def test_load_secret_env_file_and_generation(tmp_path, monkeypatch):
    monkeypatch.delenv("OG_TEST_KEY", raising=False)
    k1 = crypto.load_secret("k.b64", "OG_TEST_KEY", tmp_path)       # generated
    assert len(k1) == 32 and (tmp_path / "k.b64").exists()
    assert crypto.load_secret("k.b64", "OG_TEST_KEY", tmp_path) == k1   # re-read
    monkeypatch.setenv("OG_TEST_KEY", crypto.generate_key_b64())
    assert crypto.load_secret("k.b64", "OG_TEST_KEY", tmp_path) != k1   # env wins
    monkeypatch.setenv("OG_TEST_KEY", base64.b64encode(b"short").decode())
    with pytest.raises(ValueError):
        crypto.load_secret("k.b64", "OG_TEST_KEY", tmp_path)
