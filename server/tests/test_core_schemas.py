import copy

import pytest
from pydantic import ValidationError

from openguard_server import schemas_core as sc

DEV = "d0000000-0000-4000-8000-000000000002"
CHD = "c0ffee00-0000-4000-8000-000000000001"


def ev(**kw):
    base = dict(ts="2026-11-27T09:00:00Z", device_id=DEV, child_id=CHD, type="app_start",
                subject="Minecraft", duration_sec=0, policy_id=3)
    base.update(kw)
    return base


def test_event_valid_and_extra_field_rejected():
    assert sc.Event(**ev()).type == "app_start"
    with pytest.raises(ValidationError):
        sc.Event(**ev(url="https://example.com/secret"))


@pytest.mark.parametrize("subject", ["https://example.com/a", "example.com/path", "a?b=1", "C:\\Users\\x", "bad\x00name", ""])
def test_event_subject_never_contains_urls_paths_or_control_chars(subject):
    with pytest.raises(ValidationError):
        sc.Event(**ev(subject=subject))


def test_event_type_specific_subjects():
    sc.Event(**ev(type="domain_query", subject="www.wikipedia.org"))
    sc.Event(**ev(type="quota_warning", subject="10"))
    sc.Event(**ev(type="quota_warning", subject="schedule:5"))
    sc.Event(**ev(type="locked", subject="quota"))
    sc.Event(**ev(type="unlock_request", subject="domain:example.org"))
    sc.Event(**ev(type="override_granted", subject="pause:120"))
    sc.Event(**ev(type="tamper", subject="clock_backward", duration_sec=10800))
    for bad in (dict(type="domain_query", subject="not a host"), dict(type="locked", subject="nonsense"),
                dict(type="tamper", subject="whatever"), dict(type="unknown", subject="x"),
                dict(type="agent_state", subject="exploded")):
        with pytest.raises(ValidationError):
            sc.Event(**ev(**bad))


def test_event_numbers_are_strict_integers():
    with pytest.raises(ValidationError):
        sc.Event(**ev(duration_sec=1.5))
    with pytest.raises(ValidationError):
        sc.Event(**ev(duration_sec=-1))
    with pytest.raises(ValidationError):
        sc.Event(**ev(duration_sec="5"))
    with pytest.raises(ValidationError):
        sc.Event(**ev(ts="2026-11-27 09:00:00"))


def test_batch_limits():
    sc.EventBatch(batch_id="11111111-1111-4111-8111-111111111111", events=[ev()])
    with pytest.raises(ValidationError):
        sc.EventBatch(batch_id="11111111-1111-4111-8111-111111111111", events=[])
    with pytest.raises(ValidationError):
        sc.EventBatch(batch_id="not-a-uuid", events=[ev()])


def test_heartbeat_enum_and_extra():
    hb = dict(agent_version="1.0.0", policy_version=1, state="ok", used_seconds_today=1,
              remaining_seconds=None, agent_time="2026-11-27T09:00:00Z", clock_suspect=False, acked_commands=[])
    sc.HeartbeatRequest(**hb)
    with pytest.raises(ValidationError):
        sc.HeartbeatRequest(**{**hb, "state": "weird"})
    with pytest.raises(ValidationError):
        sc.HeartbeatRequest(**{**hb, "extra": 1})


def editable():
    return sc.builtin_default_editable()


def test_default_policy_is_valid_and_schedule_validated():
    sc.PolicyEditable(**editable())
    bad = editable(); bad["schedule"] = bad["schedule"][:6]
    with pytest.raises(ValidationError):
        sc.PolicyEditable(**bad)
    bad = editable(); bad["schedule"][0] = "2" * 48
    with pytest.raises(ValidationError):
        sc.PolicyEditable(**bad)


def test_policy_rejects_floats_bad_timezone_missing_category():
    p = editable(); p["quota"]["weekday_minutes"] = 90.5
    with pytest.raises(ValidationError):
        sc.PolicyEditable(**p)
    p = editable(); p["timezone"] = "Mars/Olympus"
    with pytest.raises(ValidationError):
        sc.PolicyEditable(**p)
    p = editable(); del p["categories"]["games"]
    with pytest.raises(ValidationError):
        sc.PolicyEditable(**p)


def test_domain_rule_normalisation_and_url_rejection():
    r = sc.DomainRule(domain="*.Example.COM.", action="block")
    assert r.domain == "example.com"
    for bad in ("https://example.com", "example.com/path", "ex ample.com", "a@b.com"):
        with pytest.raises(ValidationError):
            sc.DomainRule(domain=bad, action="block")


def test_app_rule_needs_hash_or_name_and_valid_hex():
    sc.AppRule(name="Notepad", sha256=["A" * 64], action="block")
    assert sc.AppRule(name="X", exe_names=["Game.EXE"], action="block").exe_names == ["game.exe"]
    with pytest.raises(ValidationError):
        sc.AppRule(name="X", action="block")
    with pytest.raises(ValidationError):
        sc.AppRule(name="X", sha256=["zz"], action="block")
    with pytest.raises(ValidationError):
        sc.AppRule(name="X", exe_names=["C:\\x\\game.exe"], action="block")


def test_full_policy_matches_golden_vector_shape():
    import json
    from pathlib import Path
    v = json.loads((Path(__file__).resolve().parents[2] / "tests" / "vectors" / "signing_vectors.json").read_text())
    pol = copy.deepcopy(v["policy"])
    parsed = sc.Policy(**pol)
    assert parsed.version == 7
