"""Validation with the rules of schemas/README.md, and the header's stages."""

from __future__ import annotations

import json
from pathlib import Path
from types import MappingProxyType

import pytest

from identity_protocols import schemas

REPO = Path(__file__).resolve().parents[1]


def test_a_final_dollar_means_the_end_of_the_string():
    """Python's '$' would also match before a final newline."""
    assert schemas.is_valid("common", "case-0001", definition="case_id")
    assert not schemas.is_valid("common", "case-0001\n", definition="case_id")


def test_an_integer_is_an_integer_token():
    """1.0 doesn't satisfy 'integer' or ver1, though plain JSON Schema would accept it."""
    assert schemas.is_valid("common", 1, definition="ver1")
    assert not schemas.is_valid("common", 1.0, definition="ver1")
    assert not schemas.is_valid("common", True, definition="ver1")


def _header() -> dict:
    vector = json.loads((REPO / "vectors/pure/header-rules/header-context-enroll-valid.json").read_text("utf-8"))
    return vector["inputs"]["header"]


def test_any_mapping_is_an_object():
    """A read-only view validates as the dict it wraps."""
    header = _header()
    assert schemas.first_failing_stage(header) is None
    assert schemas.first_failing_stage(MappingProxyType(header)) is None
    assert schemas.is_valid("envelope-header.v1", MappingProxyType(header))
    assert not schemas.is_valid("envelope-header.v1", MappingProxyType(header | {"crit": []}))


def test_schema_is_a_copy():
    schemas.schema("common")["$defs"].clear()
    assert "case_id" in schemas.schema("common")["$defs"]
    assert schemas.is_valid("common", "case-0001", definition="case_id")


def test_header_stages_come_from_the_schema_in_order():
    stages = schemas.header_stages()
    assert [s.code for s in stages] == [
        "UNSUPPORTED_VERSION", "ENVELOPE_MALFORMED", "UNSUPPORTED_TYPE", "ATTACHMENTS_NOT_SUPPORTED",
        "ENVELOPE_MALFORMED", "CONTEXT_INVALID", "CONSENT_REF_INVALID"]
    assert [s.step for s in stages] == [6, 6, 6, 6, 6, 10, 10]
    assert {s.step for s in stages} == {schemas.PARSE_STEP, schemas.CONTEXT_STEP}


def test_the_first_failing_stage_of_a_step():
    header = _header() | {"ver": 2, "context": {}}
    assert schemas.first_failing_stage(header).code == "UNSUPPORTED_VERSION"
    assert schemas.first_failing_stage(header, schemas.CONTEXT_STEP).code == "CONTEXT_INVALID"


def test_a_step_no_stage_carries_is_a_programming_error():
    with pytest.raises(ValueError):
        schemas.first_failing_stage(_header(), 7)


def test_every_published_schema_loads():
    names = set(schemas.schema_names())
    assert {"envelope-header.v1", "inbox.v1", "outbox.v1", "result.v1", "vector"} <= names
    for name in names:
        schemas.is_valid(name, {})
