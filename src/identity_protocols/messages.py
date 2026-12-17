"""Queue messages (07 §6.2-§6.4): the strict parse, the rules a schema can't state, and the vault's
command check.

Read every queue body with ``parse_message``. A schema can't see a duplicate key, NaN, a lone surrogate
or NUL, and a body parsed any other way can carry them. ``check_message`` and ``check_command`` take a
message ``encoding.loads`` has already parsed.
"""

from __future__ import annotations

from collections.abc import Mapping

from .encoding import loads
from .envelope import envelope_sha256, parse_header
from .errors import Code, ProtocolError
from .schemas import is_valid, schema

DIRECTIONS = ("inbox", "outbox")


def parse_message(direction: str, body: bytes | str) -> dict:
    """Parse a queue message's body with the strict parser, check it with ``check_message`` and return
    it. Every consumer of a queue runs this on each body it reads, so no message skips the parser.

    Raises ``ProtocolError``: MESSAGE_INVALID when the body isn't strict JSON (schemas/README.md), with
    nothing of the body in it; then ``check_message``'s codes. ``ValueError`` for an unknown
    direction."""
    if direction not in DIRECTIONS:
        raise ValueError(f"direction is one of {DIRECTIONS}")
    try:
        message = loads(body)
    except ValueError:
        raise ProtocolError(Code.MESSAGE_INVALID) from None
    check_message(direction, message)
    return message


def check_message(direction: str, message: Mapping) -> None:
    """Check a queue message, parsed with ``encoding.loads``: its schema (MESSAGE_INVALID), then the
    cross-field rules.

    - An inbox command goes to ``check_command``, so a command the vault must answer is ARGS_INVALID,
      not MESSAGE_INVALID.
    - An inbox action's envelope_sha256 is its envelope's (ENVELOPE_SHA256_MISMATCH), and its action_id
      is its envelope header's (ACTION_ID_MISMATCH). An envelope whose header doesn't parse passes here:
      parsing it reports its own code.
    - An action_result's action_id is its result's (ACTION_ID_MISMATCH).
    - A published kid names the message's vault_id (KID_VAULT_MISMATCH).

    The vault answers the two inbox mismatches with result codes of the same names, flagged. PersonalID
    leaves an outbox message that breaks a rule unapplied, for the DLQ (07 §6.4).

    Raises ``ProtocolError`` with one of those codes; and ``ValueError`` for an unknown direction."""
    if direction not in DIRECTIONS:
        raise ValueError(f"direction is one of {DIRECTIONS}")
    if direction == "inbox" and isinstance(message, Mapping) and message.get("type") == "command":
        check_command(message)
        return
    if not is_valid(f"{direction}.v1", message):
        raise ProtocolError(Code.MESSAGE_INVALID)
    kind = message["type"]
    if kind == "action":
        if envelope_sha256(message["envelope"]) != message["envelope_sha256"]:
            raise ProtocolError(Code.ENVELOPE_SHA256_MISMATCH)
        try:
            envelope = parse_header(message["envelope"])
        except ProtocolError:
            return
        if envelope.action_id != message["action_id"]:
            raise ProtocolError(Code.ACTION_ID_MISMATCH)
    elif kind == "action_result" and message["result"]["action_id"] != message["action_id"]:
        raise ProtocolError(Code.ACTION_ID_MISMATCH)
    elif kind == "transport_key_published" and message["kid"].split(":", 1)[0] != message["vault_id"]:
        raise ProtocolError(Code.KID_VAULT_MISMATCH)


def known_commands() -> frozenset[str]:
    return frozenset(schema("inbox-command.v1")["$defs"]["known_commands"]["enum"])


def check_command(message: Mapping) -> None:
    """The vault's check of an inbox command, parsed with ``encoding.loads``, before it acts on it
    (schemas/README.md, "Commands").

    A message that fails the command wrapper can't be answered: MESSAGE_INVALID, for the DLQ. Every
    other command gets a command_result, so a wrapper-valid command whose name the vault doesn't know,
    whose issuer may not send it (07 §6.2, "Who may issue what") or whose args fail is ARGS_INVALID.

    Raises ``ProtocolError``: MESSAGE_INVALID or ARGS_INVALID."""
    if not is_valid("inbox-command.v1", message, definition="wrapper"):
        raise ProtocolError(Code.MESSAGE_INVALID)
    if message["command"] not in known_commands() or not is_valid("inbox-command.v1", message):
        raise ProtocolError(Code.ARGS_INVALID)
