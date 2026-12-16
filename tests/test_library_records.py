"""Records: what check_record returns, and what it refuses beyond the vectors."""

from __future__ import annotations

import pytest

from identity_protocols.errors import ProtocolError
from identity_protocols.records import check_record
from support import pure_vectors

RECORDS = {v["id"]: v["inputs"] for v in pure_vectors("check_record")}


def test_check_record_returns_the_parsed_record():
    i = RECORDS["records-enroll-valid"]
    record = check_record("enroll", i["record"].encode("utf-8"), i["header_model_sha256"],
                          i["registered_embedding_dim"])
    assert record["hand"] == "left" and len(record["templates"]) == 5


def test_check_record_skips_the_size_check_without_a_registered_model():
    """05 §7.3 stores an enrolment before its model is registered; the size is checked only against a
    registered model."""
    i = RECORDS["records-enroll-dimension-not-the-models"]
    check_record("enroll", i["record"], i["header_model_sha256"], None)
    with pytest.raises(ProtocolError):
        check_record("enroll", i["record"], i["header_model_sha256"], 512)


@pytest.mark.parametrize("plaintext", [
    b"[" * 100_000 + b"]" * 100_000, '{"a":' * 100_000, b'{"reason":"\\udc00"}', b"\xff\xfe{}",
])
def test_hostile_plaintext_is_record_invalid(plaintext):
    with pytest.raises(ProtocolError) as raised:
        check_record("delete", plaintext, None, None)
    assert raised.value.code == "RECORD_INVALID"


def test_a_record_failure_carries_nothing_of_the_record():
    i = RECORDS["records-enroll-not-normalised"]
    with pytest.raises(ProtocolError) as raised:
        check_record("enroll", i["record"], i["header_model_sha256"], i["registered_embedding_dim"])
    assert raised.value.args == ("RECORD_INVALID",) and raised.value.__cause__ is None


@pytest.mark.parametrize("action_type", ["reenroll", "enrol", None])
def test_an_unknown_action_type_is_a_programming_error(action_type):
    with pytest.raises(ValueError):
        check_record(action_type, "{}", None, None)
