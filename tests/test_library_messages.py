"""Queue messages: check_command against every command the vault scenarios deliver, check_message
against every inbox action they deliver, and parse_message on bodies as read from a queue."""

from __future__ import annotations

import json

import pytest

from identity_protocols.envelope import envelope_sha256
from identity_protocols.errors import ProtocolError
from identity_protocols.messages import check_command, check_message, known_commands, parse_message
from support import pure_vectors, scenario_vectors

MESSAGES = {v["id"]: v["inputs"]["message"] for v in pure_vectors("check_message")}
INBOX_ACTION_TEXT = json.dumps(MESSAGES["messages-check-inbox-action"])


def _delivered(kind):
    for v in scenario_vectors():
        outbox = [m for s in v["expect"].get("vault", {}).get("steps", []) for m in s["outbox"]]
        for s in v["steps"]:
            message = s.get("deliver", {})
            if message.get("type") == kind:
                yield v, message, outbox


def _commands():
    for v, message, outbox in _delivered("command"):
        (result,) = [m for m in outbox if m["type"] == "command_result" and m["command_id"] == message["command_id"]]
        yield pytest.param(message, result, id=f"{v['id']}/{message['command']}")


def _actions():
    for v, message, outbox in _delivered("action"):
        results = [m["result"] for m in outbox
                   if m["type"] == "action_result" and m["action_id"] == message["action_id"]]
        code = results[0]["code"] if results else None
        yield pytest.param(message, code, id=f"{v['id']}/{message['action_id'][-8:]}")


@pytest.mark.parametrize("message,result", list(_commands()))
def test_commands_agree_with_the_scenarios(message, result):
    """Through check_command and through check_message, which hands an inbox command to it."""
    for check in (check_command, lambda m: check_message("inbox", m)):
        try:
            check(message)
        except ProtocolError as e:
            assert (result["status"], result["code"]) == ("rejected", e.code) == ("rejected", "ARGS_INVALID")
        else:
            assert not (result["status"] == "rejected" and result["code"] == "ARGS_INVALID")


@pytest.mark.parametrize("message,code", list(_actions()))
def test_check_message_agrees_with_the_scenarios(message, code):
    try:
        check_message("inbox", message)
    except ProtocolError as e:
        assert e.code == code
    else:
        assert code not in ("ACTION_ID_MISMATCH", "ENVELOPE_SHA256_MISMATCH")


@pytest.mark.parametrize("check", [check_command, lambda m: check_message("inbox", m)])
def test_a_command_with_no_valid_wrapper_cant_be_answered(check):
    with pytest.raises(ProtocolError) as raised:
        check({"ver": 1, "type": "command"})
    assert raised.value.code == "MESSAGE_INVALID"


def test_an_unparseable_envelope_passes_for_parse_header_to_report():
    message = MESSAGES["messages-check-inbox-action"]
    envelope = "AAAA.." + message["envelope"].split(".", 2)[2]
    check_message("inbox", dict(message, envelope=envelope, envelope_sha256=envelope_sha256(envelope)))


def test_the_known_commands():
    assert known_commands() == {"create_vault", "register_application", "delete_entry", "rotate_transport_key",
                                "register_model"}


def test_check_message_refuses_an_unknown_direction():
    with pytest.raises(ValueError):
        check_message("sideways", {})


@pytest.mark.parametrize("encode", [str, lambda text: text.encode("utf-8")], ids=["str", "bytes"])
def test_parse_message_returns_the_checked_message(encode):
    assert parse_message("inbox", encode(INBOX_ACTION_TEXT)) == MESSAGES["messages-check-inbox-action"]


@pytest.mark.parametrize("body", [
    b"\xef\xbb\xbf" + INBOX_ACTION_TEXT.encode(),
    INBOX_ACTION_TEXT.encode("utf-16"),
    INBOX_ACTION_TEXT[:-1] + ', "x": "\\u0000"}',
], ids=["byte-order-mark", "utf-16", "nul"])
def test_parse_message_refuses_what_the_strict_parser_refuses_and_quotes_nothing(body):
    with pytest.raises(ProtocolError) as raised:
        parse_message("inbox", body)
    assert (raised.value.code, str(raised.value)) == ("MESSAGE_INVALID", "MESSAGE_INVALID")
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


def test_parse_message_refuses_an_unknown_direction_before_parsing():
    with pytest.raises(ValueError, match="direction"):
        parse_message("sideways", b"not json")
