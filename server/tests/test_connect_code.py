import re

import pytest

from openguard_server.services.connect_code import PREFIX, make_connect_code, parse_connect_code

PIN = "sha256:" + "ab" * 32


def test_round_trip():
    code = make_connect_code("https://192.168.1.5:8443/", "UWKR7VEX", PIN)
    assert code.startswith(PREFIX)
    assert parse_connect_code(code) == {"server": "https://192.168.1.5:8443", "code": "UWKR7VEX", "pin": PIN}


def test_is_one_clean_token_that_survives_copy_paste():
    code = make_connect_code("https://my-server.example:8443", "UWKR7VEX", PIN)
    assert re.fullmatch(r"OGK1-[A-Za-z0-9_-]+", code)          # no spaces, no '=' padding, no characters shells treat specially
    assert parse_connect_code("  " + code + "\r\n") == parse_connect_code(code)


def test_contains_only_what_the_pairing_page_already_shows():
    import base64, json
    body = make_connect_code("https://s:8443", "UWKR7VEX", PIN)[len(PREFIX):]
    assert set(json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))) == {"s", "c", "p"}


@pytest.mark.parametrize("bad", ["", "hello", "OGK2-abc", PREFIX, PREFIX + "!!!", PREFIX + "e30"])
def test_rejects_garbage_with_a_readable_message(bad):
    with pytest.raises(ValueError, match="OpenGuard|damaged|valid"):
        parse_connect_code(bad)


def test_rejects_a_truncated_code():
    code = make_connect_code("https://s:8443", "UWKR7VEX", PIN)
    with pytest.raises(ValueError):
        parse_connect_code(code[:-12])


@pytest.mark.parametrize("server,pairing,pin", [("http://s:8443", "UWKR7VEX", PIN), ("https://s:8443", "SHORT", PIN),
                                                ("https://s:8443", "UWKR7VEX", "sha256:zz"), ("https://s 8443", "UWKR7VEX", PIN)])
def test_rejects_unsafe_or_malformed_fields(server, pairing, pin):
    with pytest.raises(ValueError):
        parse_connect_code(make_connect_code(server, pairing, pin))
