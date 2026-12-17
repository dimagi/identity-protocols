"""Envelopes: open through an unwrap callback, seal with fresh randomness, and refuse safely."""

from __future__ import annotations

import json
from types import MappingProxyType

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from identity_protocols.encoding import b64url_encode
from identity_protocols.envelope import (
    ENCRYPTED_KEY_BYTES, Envelope, UnwrapError, check_context, open_envelope, parse_header, seal,
)
from identity_protocols.errors import Code, ProtocolError
from identity_protocols.resources import limits
from identity_protocols.schemas import header_stages
from support import pure_vectors, transport_key, transport_public_spki, unwrap_with_test_key

OPENS = {v["id"]: v for v in pure_vectors("open")}
ENROLL = OPENS["envelope-enroll-opens"]
COMPACT = ENROLL["inputs"]["envelope"]


def _with_part(index: int, raw: bytes) -> str:
    parts = COMPACT.split(".")
    parts[index] = b64url_encode(raw)
    return ".".join(parts)


def _never_called(kid, encrypted_key):
    pytest.fail("the callback was called")


def test_every_header_stage_code_is_a_code():
    assert {stage.code for stage in header_stages()} <= set(Code)


def test_opens_through_a_test_unwrap_callback():
    seen = []

    def unwrap(kid: str, encrypted_key: bytes) -> bytes:
        seen.append((kid, len(encrypted_key)))
        return unwrap_with_test_key(kid, encrypted_key)

    opened = open_envelope(COMPACT, unwrap)
    assert opened.plaintext.decode("utf-8") == ENROLL["expect"]["library"]["plaintext"]
    assert opened.header == ENROLL["expect"]["library"]["header"]
    assert seen == [(opened.header["kid"], ENCRYPTED_KEY_BYTES)], "the callback gets the kid and the RSA-3072 block"


@pytest.mark.parametrize("index,raw", [
    (1, b""), (1, b"\x00" * (ENCRYPTED_KEY_BYTES - 1)), (1, b"\x00" * (ENCRYPTED_KEY_BYTES + 1)),
    (1, b"\x00" * 100_000), (2, b"\x00" * 11), (2, b""), (4, b"\x00" * 15), (4, b"\x00" * 17),
])
def test_a_part_of_the_wrong_length_is_refused_before_the_callback(index, raw):
    """A KMS key would be asked to decrypt something no RSA-3072 key produced."""
    with pytest.raises(ProtocolError) as raised:
        open_envelope(_with_part(index, raw), _never_called)
    assert raised.value.code == "DECRYPT_FAILED"


def test_an_unwrap_error_is_decrypt_failed():
    def refuse(kid, encrypted_key):
        raise UnwrapError

    with pytest.raises(ProtocolError) as raised:
        open_envelope(COMPACT, refuse)
    assert raised.value.code == "DECRYPT_FAILED"


def test_any_other_callback_failure_propagates_so_the_caller_can_retry():
    class Throttled(Exception):
        pass

    def throttled(kid, encrypted_key):
        raise Throttled

    with pytest.raises(Throttled):
        open_envelope(COMPACT, throttled)


@pytest.mark.parametrize("wrap", [bytes, bytearray, memoryview])
def test_the_callback_may_return_any_bytes_like_value(wrap):
    opened = open_envelope(COMPACT, lambda kid, key: wrap(unwrap_with_test_key(kid, key)))
    assert opened.header == ENROLL["expect"]["library"]["header"]


@pytest.mark.parametrize("returned", ["not bytes", None, 32])
def test_a_callback_that_returns_something_else_is_a_bug_that_propagates(returned):
    with pytest.raises(TypeError):
        open_envelope(COMPACT, lambda kid, key: returned)


@pytest.mark.parametrize("cek", [b"", b"\x00" * 16, b"\x00" * 33])
def test_a_content_key_of_the_wrong_size_is_decrypt_failed(cek):
    with pytest.raises(ProtocolError) as raised:
        open_envelope(COMPACT, lambda kid, key: cek)
    assert raised.value.code == "DECRYPT_FAILED"


def test_a_failure_carries_the_code_and_nothing_of_the_input():
    tampered = OPENS["envelope-tampered-header"]["inputs"]["envelope"]
    with pytest.raises(ProtocolError) as raised:
        open_envelope(tampered, unwrap_with_test_key)
    error = raised.value
    assert str(error) == "DECRYPT_FAILED" and error.args == ("DECRYPT_FAILED",)
    assert error.__cause__ is None and error.__suppress_context__, "the underlying exception is dropped"


def test_reprs_carry_no_plaintext_and_no_parts():
    opened = open_envelope(COMPACT, unwrap_with_test_key)
    record = json.loads(opened.plaintext)
    shown = repr(opened)
    assert opened.header["action_id"] in shown, "the routing fields are shown"
    for secret in (record["templates"][0]["vector"], "templates", COMPACT.split(".")[3][:40],
                   repr(opened.envelope.encrypted_key)[:40]):
        assert secret not in shown


def test_parse_header_returns_the_parts():
    envelope = parse_header(COMPACT)
    assert isinstance(envelope, Envelope)
    assert envelope.compact == COMPACT
    assert envelope.protected == COMPACT.split(".")[0]
    assert (len(envelope.iv), len(envelope.tag), len(envelope.encrypted_key)) == (12, 16, ENCRYPTED_KEY_BYTES)
    assert (envelope.type, envelope.action_id) == (envelope.header["type"], envelope.header["action_id"])


@pytest.mark.parametrize("compact,code", [
    (None, "ENVELOPE_MALFORMED"),
    (COMPACT[:-1] + "é", "ENVELOPE_MALFORMED"),
    (COMPACT + ".", "ENVELOPE_MALFORMED"),
    ("A" * (limits()["envelope_max_chars"] + 1), "ENVELOPE_TOO_LARGE"),
    (b64url_encode(b"[" * 50_000 + b"]" * 50_000) + "....", "ENVELOPE_MALFORMED"),
])
def test_parse_header_refuses_hostile_input_with_a_code(compact, code):
    with pytest.raises(ProtocolError) as raised:
        parse_header(compact)
    assert raised.value.code == code


def _header() -> dict:
    return dict(ENROLL["expect"]["library"]["header"])


def test_seal_opens_and_uses_fresh_randomness():
    record = ENROLL["expect"]["library"]["plaintext"].encode("utf-8")
    first = seal(_header(), record, transport_public_spki())
    second = seal(MappingProxyType(_header()), record, transport_key().public_key())
    assert first != second, "a fresh content key and IV each time"
    for compact in (first, second):
        opened = open_envelope(compact, unwrap_with_test_key)
        assert opened.plaintext == record and opened.header == _header()


def test_seal_refuses_a_header_that_would_be_refused():
    header = _header()
    header["type"] = "verify"  # an enrol's consent_ref on a verify
    with pytest.raises(ProtocolError) as raised:
        seal(header, b"{}", transport_public_spki())
    assert raised.value.code == "CONSENT_REF_INVALID"
    header = _header() | {"crit": ["type"]}
    with pytest.raises(ProtocolError) as raised:
        seal(header, b"{}", transport_public_spki())
    assert raised.value.code == "ENVELOPE_MALFORMED"


@pytest.mark.parametrize("change", [
    lambda h: {"action_id": h["action_id"] + "\x00"},
    lambda h: {"vault_key": h["vault_key"] + "\ud800"},
    lambda h: {"ver": float("nan")},
], ids=["nul", "lone-surrogate", "nan"])
def test_seal_refuses_a_header_whose_json_parse_header_would_refuse(change):
    """parse_header's strict parser refuses these before any stage judges a value, so seal does too."""
    header = _header()
    header |= change(header)
    with pytest.raises(ProtocolError) as raised:
        seal(header, b"{}", transport_public_spki())
    assert raised.value.code == "ENVELOPE_MALFORMED"


def test_seal_refuses_a_key_that_isnt_rsa_3072():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    with pytest.raises(ValueError):
        seal(_header(), b"{}", small)


def test_seal_refuses_an_oversized_envelope():
    with pytest.raises(ProtocolError) as raised:
        seal(_header(), b" " * limits()["envelope_max_chars"], transport_public_spki())
    assert raised.value.code == "ENVELOPE_TOO_LARGE"


def test_check_context_runs_step_10_on_a_parsed_header():
    header = parse_header(COMPACT).header
    check_context(header)
    check_context(MappingProxyType(header))
    bad = json.loads(json.dumps(header))
    bad["context"]["case_id"] = "case 0001"
    with pytest.raises(ProtocolError) as raised:
        check_context(bad)
    assert raised.value.code == "CONTEXT_INVALID"
