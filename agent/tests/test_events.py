import pytest
from openguard_agent.events import Event, EventError, EventFactory, FIELDS, ALLOWED_TYPES, clean_subject

GOOD = dict(ts="2026-11-27T09:00:00Z", device_id="d", child_id="c", type="app_start", subject="Minecraft", duration_sec=0, policy_id=3)


def test_schema_has_exactly_seven_fields():
    assert FIELDS == ("ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id")
    assert set(Event.from_dict(GOOD).to_dict()) == set(FIELDS)


def test_extra_field_rejected():
    with pytest.raises(EventError):
        Event.from_dict({**GOOD, "window_title": "secret"})


def test_missing_field_rejected():
    d = dict(GOOD); d.pop("subject")
    with pytest.raises(EventError):
        Event.from_dict(d)


@pytest.mark.parametrize("subject", ["https://example.com/a", "example.com/path", "a?b=1", "x\ny", "C:\\Users\\me", "a" * 121])
def test_urls_paths_and_long_subjects_rejected(subject):
    with pytest.raises(EventError):
        Event.from_dict({**GOOD, "subject": subject})


def test_unknown_type_and_bad_numbers_rejected():
    for bad in ({"type": "keystroke"}, {"duration_sec": -1}, {"duration_sec": 1.5}, {"policy_id": True}, {"ts": "yesterday"}):
        with pytest.raises(EventError):
            Event.from_dict({**GOOD, **bad})


def test_clean_subject_strips_urls():
    assert clean_subject("https://www.example.com/watch?v=1") == "www.example.com"
    assert clean_subject("example.com/a/b") == "example.com"


def test_factory_builds_valid_events():
    f = EventFactory("d", "c", lambda: 1_800_000_000, lambda: 9)
    e = f.make("quota_warning", "5")
    assert e.policy_id == 9 and e.ts.endswith("Z") and e.type in ALLOWED_TYPES
