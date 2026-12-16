"""Strict JSON and canonical base64url (schemas/README.md): hostile input is refused, never raised past
the caller as anything but ValueError."""

from __future__ import annotations

import pytest

from identity_protocols.encoding import b64url_decode, b64url_encode, dumps_compact, loads
from identity_protocols.resources import limits

MAX_DEPTH = limits()["json_max_depth"]


def nested(depth: int) -> str:
    """Arrays nested ``depth`` deep, the outermost counting as 1."""
    return "[" * depth + "]" * depth


@pytest.mark.parametrize("data,message", [
    (b'{"a":1,"a":2}', "duplicate key"),
    (b'{"a":{"b":1,"b":1}}', "duplicate key"),
    (b'{"a":NaN}', "NaN and Infinity aren't JSON"),
    (b'{"a":Infinity}', "NaN and Infinity aren't JSON"),
    (b'{"a":-Infinity}', "NaN and Infinity aren't JSON"),
    (b'{"a":1e999}', "a number too large to be finite"),
    (b'{"a":"\\ud800"}', "a lone surrogate"),
    (b'{"\\udfff":1}', "a lone surrogate"),
    (b'{"a":"x\\u0000y"}', "a NUL character"),
    (b'{"\\u0000":1}', "a NUL character"),
    (b'[1,{"a":["ok","\\u0000"]}]', "a NUL character"),
    (b'{"a":"x\x00y"}', "not JSON"),
    (b'\xef\xbb\xbf{"a":1}', "byte-order mark"),
    ('{"a":1}'.encode("utf-16"), "not UTF-8"),
    (b'{"a":"\xff"}', "not UTF-8"),
    (b"not json", "not JSON"),
    (nested(MAX_DEPTH + 1).encode(), "too deeply nested"),
    (nested(100_000).encode(), "too deeply nested"),
    ('{"a":' * 100_000, "too deeply nested"),
])
def test_loads_refuses_with_a_fixed_message(data, message):
    """The message names the problem from a fixed set and never quotes the input."""
    with pytest.raises(ValueError) as raised:
        loads(data)
    assert str(raised.value) == message
    assert raised.value.__cause__ is None


def test_nesting_is_counted_outside_strings():
    innermost = loads(nested(MAX_DEPTH))
    for _ in range(MAX_DEPTH - 1):
        (innermost,) = innermost
    assert innermost == []
    assert loads('["' + "[" * 1000 + '"]') == ["[" * 1000]
    assert loads('["\\"[[[[", 1]') == ['"[[[[', 1]


def test_a_surrogate_pair_is_one_character():
    assert loads(b'"\\ud83d\\ude00"') == "\U0001F600"


def test_only_nul_among_control_escapes_is_refused():
    """PostgreSQL stores the other control characters in text and jsonb."""
    assert loads(b'{"\\u0001":"\\u001f\\t"}') == {"\x01": "\x1f\t"}


def test_an_escaped_backslash_before_u0000_is_text():
    """The decoded string is a backslash and five characters, with no NUL in it."""
    assert loads(b'{"a":"\\\\u0000"}') == {"a": "\\u0000"}


def test_loads_keeps_integers_and_floats_apart():
    value = loads(b'{"i":1,"f":1.0,"big":' + b"9" * 400 + b"}")
    assert type(value["i"]) is int and type(value["f"]) is float and type(value["big"]) is int


def test_dumps_compact_has_no_whitespace():
    assert dumps_compact({"a": [1, "é"]}) == '{"a":[1,"\\u00e9"]}'


@pytest.mark.parametrize("data", [b"", b"\x00", b"\xff" * 3, bytes(range(17))])
def test_base64url_round_trips(data):
    assert b64url_decode(b64url_encode(data)) == data


@pytest.mark.parametrize("text", ["AB", "AQ==", "A+/x", "A", "AR", "QQ\n", None])
def test_base64url_refuses_padding_other_alphabets_and_non_canonical_bits(text):
    """'AR' decodes to the same byte as the canonical 'AQ' with a non-zero pad bit."""
    with pytest.raises(ValueError):
        b64url_decode(text)
