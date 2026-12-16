"""Sealed records, the envelope's plaintext (05 §3)."""

from __future__ import annotations

import math
import struct

from .actions import ActionType
from .encoding import b64url_decode, loads
from .errors import Code, ProtocolError
from .resources import limits
from .schemas import is_valid

_ENCODINGS = {"f32le": ("<{}f", 4)}  # 05 §3.1: float32, little-endian


def check_record(action_type: str, plaintext: bytes | str, header_model_sha256: str | None,
                 registered_embedding_dim: int | None) -> dict:
    """Check a decrypted record, and return it parsed.

    Checks, in order: strict JSON; the record schema for the header's type (1-32 templates or samples);
    for enrol and verify, ``model.model_sha256`` equal to the header's; ``model.embedding_dim`` equal to
    the registered model's; and each template's or sample's vector, its length for the encoding and its
    L2 norm within the tolerance. Whether the modality's matcher accepts the strategy is the vault's to
    check.

    Pass ``registered_embedding_dim=None`` only for an enrolment that arrives before its model is
    registered: 05 §7.3 stores it anyway. A verify for an unregistered model waits for its model, and is
    checked once it registers.

    Raises ``ProtocolError(RECORD_INVALID)``, with nothing of the record in it; and ``ValueError`` for an
    unknown action type."""
    action_type = ActionType(action_type)
    try:
        record = loads(plaintext)
    except ValueError:
        raise ProtocolError(Code.RECORD_INVALID) from None
    if not is_valid(f"record-{action_type}.v1", record):
        raise ProtocolError(Code.RECORD_INVALID)
    if action_type is ActionType.DELETE:
        return record
    model = record["model"]
    dim = model["embedding_dim"]
    if model["model_sha256"] != header_model_sha256:
        raise ProtocolError(Code.RECORD_INVALID)
    if registered_embedding_dim is not None and dim != registered_embedding_dim:
        raise ProtocolError(Code.RECORD_INVALID)
    if model["encoding"] not in _ENCODINGS:  # a later encoding this library can't decode yet (05 §9)
        raise ProtocolError(Code.RECORD_INVALID)
    layout, width = _ENCODINGS[model["encoding"]]
    tolerance = limits()["norm_tolerance"]
    for item in record["templates" if action_type is ActionType.ENROLL else "samples"]:
        try:
            raw = b64url_decode(item["vector"])
        except ValueError:
            raise ProtocolError(Code.RECORD_INVALID) from None
        if len(raw) != width * dim:
            raise ProtocolError(Code.RECORD_INVALID)
        norm = math.sqrt(math.fsum(v * v for v in struct.unpack(layout.format(dim), raw)))
        if not abs(norm - 1) < tolerance:  # written so that a NaN norm fails
            raise ProtocolError(Code.RECORD_INVALID)
    return record
