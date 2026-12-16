"""Metadata: what check_metadata returns, and the canonical-text lexer."""

from __future__ import annotations

import pytest

from identity_protocols.encoding import b64url_decode, sha256_hex
from identity_protocols.errors import ProtocolError
from identity_protocols.metadata import check_metadata, is_canonical_text
from support import pure_vectors

METADATA = {v["id"]: v["inputs"] for v in pure_vectors("check_metadata")}


def test_check_metadata_returns_the_document():
    i = METADATA["metadata-enroll-valid"]
    data = b64url_decode(i["metadata"])
    document = check_metadata("enroll", data, **i["header"])
    assert document["ver"] == 1 and sha256_hex(data) == i["header"]["meta_sha256"]


def test_deep_nesting_is_meta_invalid():
    data = b"[" * 8000 + b"]" * 8000
    with pytest.raises(ProtocolError) as raised:
        check_metadata("verify", data, meta_sha256=sha256_hex(data), model_sha256="0" * 64)
    assert raised.value.code == "META_INVALID"


@pytest.mark.parametrize("action_type", ["reenroll", "enrol", None])
def test_an_unknown_action_type_is_a_programming_error(action_type):
    with pytest.raises(ValueError):
        check_metadata(action_type, b"{}", meta_sha256=None, model_sha256=None)


@pytest.mark.parametrize("text,canonical", [
    ('{"a":1,"b":"x y"}', True),
    ('{"a": 1}', False),
    ('{"a":"\\"q\\" \\\\"}', True),
    ('{"a":"\\u0041"}', False),
    ('{"a":"\\n"}', False),
    ('{"a":"\\', False),
    ('{"a":' + "1" * 24 + "}", True),
    ('{"a":' + "1" * 25 + "}", False),
    ('{"a":-1.5e-3}', True),
])
def test_canonical_text(text, canonical):
    assert is_canonical_text(text.encode("ascii")) is canonical
