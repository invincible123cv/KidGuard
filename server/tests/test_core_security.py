from datetime import datetime, timedelta

import pytest

from openguard_server import security as sec


def test_password_policy_min_length_and_weakness():
    assert sec.validate_password("short") is not None
    assert sec.validate_password("a" * 9) is not None
    assert sec.validate_password("aaaaaaaaaaaa") is not None          # repetitive
    assert sec.validate_password("demo@example.com", "demo@example.com") is not None
    assert sec.validate_password("correct horse battery") is None


def test_password_hash_roundtrip_and_wrong_password():
    h = sec.hash_password("correct horse battery")
    assert h != "correct horse battery"
    assert sec.verify_password(h, "correct horse battery")
    assert not sec.verify_password(h, "wrong horse battery")
    assert not sec.verify_password("garbage", "x")
    assert not sec.verify_password("scrypt$99999999$8$1$AA==$AA==", "x")   # absurd params refused


def test_scrypt_fallback_format(monkeypatch):
    monkeypatch.setattr(sec, "_ARGON", None)
    h = sec.hash_password("another long passphrase")
    assert h.startswith("scrypt$")
    assert sec.verify_password(h, "another long passphrase")
    assert not sec.verify_password(h, "nope nope nope")


def test_lockout_after_five_failures_for_fifteen_minutes():
    now = datetime(2026, 1, 1, 12, 0, 0)
    failed, locked = 0, None
    for i in range(4):
        failed, locked = sec.register_failure(failed, locked, now)
        assert locked is None
    failed, locked = sec.register_failure(failed, locked, now)
    assert locked == now + timedelta(minutes=15)
    assert sec.is_locked(locked, now + timedelta(minutes=14, seconds=59))
    assert not sec.is_locked(locked, now + timedelta(minutes=15, seconds=1))
    # failures while locked do not extend the lock
    f2, l2 = sec.register_failure(failed, locked, now + timedelta(minutes=1))
    assert l2 == locked


def test_rate_limiter_sliding_window():
    t = [0.0]
    rl = sec.RateLimiter(clock=lambda: t[0])
    assert all(rl.hit("ip", 3, 60) for _ in range(3))
    assert not rl.hit("ip", 3, 60)
    assert rl.hit("other", 3, 60)
    t[0] = 61
    assert rl.hit("ip", 3, 60)


def test_pairing_code_shape_normalisation_and_hash():
    code = sec.generate_pairing_code()
    assert len(code) == 8 and set(code) <= set(sec.PAIRING_ALPHABET)
    assert sec.normalize_pairing_code(" " + code[:4].lower() + "-" + code[4:].lower()) == code
    assert sec.normalize_pairing_code("ABCD0123") is None           # 0 / 1 not in alphabet
    assert sec.normalize_pairing_code("SHORT") is None
    h = sec.hash_pairing_code(code, b"k" * 32)
    assert h != code and len(h) == 64
    assert h == sec.hash_pairing_code(code, b"k" * 32)
    assert h != sec.hash_pairing_code(code, b"z" * 32)


def test_access_token_valid_expired_tampered():
    key = b"k" * 32
    tok = sec.make_access_token(key, "dev-1", now=1000)
    assert tok.startswith("og1.")
    assert sec.verify_access_token(key, tok, now=1500)["sub"] == "dev-1"
    with pytest.raises(sec.TokenError) as e:
        sec.verify_access_token(key, tok, now=1000 + 900)
    assert e.value.code == "token_expired"
    with pytest.raises(sec.TokenError) as e:
        sec.verify_access_token(b"x" * 32, tok, now=1500)
    assert e.value.code == "unauthorized"
    head, payload, sig = tok.split(".")
    for bad in (f"{head}.{payload}x.{sig}", "garbage", f"og2.{payload}.{sig}", ""):
        with pytest.raises(sec.TokenError):
            sec.verify_access_token(key, bad, now=1500)


def test_refresh_token_and_hashing():
    t = sec.generate_refresh_token()
    assert len(t) == 43
    assert sec.hash_token(t) == sec.hash_token(t) and sec.hash_token(t) != t


def test_csrf_and_origin_checks():
    tok = sec.new_csrf_token()
    assert sec.csrf_ok(tok, tok)
    assert not sec.csrf_ok(tok, tok + "x")
    assert not sec.csrf_ok(tok, None) and not sec.csrf_ok(None, tok)
    assert sec.origin_ok(None, "localhost:8443")
    assert sec.origin_ok("https://localhost:8443", "localhost:8443")
    assert not sec.origin_ok("https://evil.example", "localhost:8443")
    assert not sec.origin_ok("null", "localhost:8443")
