"""The metadata document submitted beside an enrol or verify envelope (05 §4)."""

from __future__ import annotations

from .actions import ActionType
from .encoding import loads, sha256_hex
from .errors import Code, ProtocolError
from .resources import limits
from .schemas import is_valid

_NUMBER_START = frozenset("-0123456789")
_NUMBER_CHARS = frozenset("-+.eE0123456789")


def is_canonical_text(data: bytes) -> bool:
    """05 §4's canonical text: printable ASCII bytes only (so no byte-order mark, no other encoding and
    no control character); no whitespace outside strings; no escape but \\" and \\\\ (P); and no number
    token longer than limits.json's metadata_number_max_chars. PersonalID stores the exact text, so any
    slack in it would be a channel out of the identity app."""
    if any(b < 0x20 or b > 0x7E for b in data):
        return False
    text, max_number, i = data.decode("ascii"), limits()["metadata_number_max_chars"], 0
    while i < len(text):
        char = text[i]
        if char == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                if text[i] == "\\":
                    if i + 1 >= len(text) or text[i + 1] not in '"\\':
                        return False
                    i += 1
                i += 1
        elif char == " ":
            return False
        elif char in _NUMBER_START:
            start = i
            while i + 1 < len(text) and text[i + 1] in _NUMBER_CHARS:
                i += 1
            if i + 1 - start > max_number:
                return False
        i += 1
    return True


def check_metadata(action_type: str, data: bytes | None, *, meta_sha256: str | None,
                   model_sha256: str | None) -> dict | None:
    """Check a submitted metadata document against its envelope's header, and return it parsed.

    In 07 §3.3 step 12's order: present on enrol and verify (META_MISSING) and absent on delete
    (META_INVALID); at most limits.json's metadata_max_bytes (META_TOO_LARGE); canonical text
    (META_INVALID); hashes to the header's ``meta_sha256`` (META_MISMATCH); strict JSON and the
    allow-list schema for the type (META_INVALID); its ``model_sha256`` equal to the header's
    (META_MISMATCH).

    Raises ``ProtocolError`` with one of those codes; and ``ValueError`` for an unknown action type."""
    action_type = ActionType(action_type)
    if action_type is ActionType.DELETE:
        if data is not None:
            raise ProtocolError(Code.META_INVALID)
        return None
    if data is None:
        raise ProtocolError(Code.META_MISSING)
    if len(data) > limits()["metadata_max_bytes"]:
        raise ProtocolError(Code.META_TOO_LARGE)
    if not is_canonical_text(data):
        raise ProtocolError(Code.META_INVALID)
    if sha256_hex(data) != meta_sha256:
        raise ProtocolError(Code.META_MISMATCH)
    try:
        document = loads(data)
    except ValueError:
        raise ProtocolError(Code.META_INVALID) from None
    if not is_valid(f"metadata-{action_type}.v1", document):
        raise ProtocolError(Code.META_INVALID)
    if document["model_sha256"] != model_sha256:
        raise ProtocolError(Code.META_MISMATCH)
    return document
