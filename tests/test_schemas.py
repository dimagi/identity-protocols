"""The schemas themselves: valid draft 2020-12, resolvable, consistent with the constants."""

import re

import pytest
from jsonschema import Draft202012Validator
from referencing.exceptions import Unresolvable

from support import BASE_URI, EcmaValidator, codes, registry, schemas, strategies

ALL = sorted(schemas())


@pytest.mark.parametrize("name", ALL)
def test_schema_is_valid_draft_2020_12(name):
    schema = schemas()[name]
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == f"{BASE_URI}{name}.schema.json"
    Draft202012Validator.check_schema(schema)


def _refs(node):
    if isinstance(node, dict):
        if "$ref" in node:
            yield node["$ref"]
        for value in node.values():
            yield from _refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from _refs(value)


@pytest.mark.parametrize("name", ALL)
def test_every_ref_resolves(name):
    schema = schemas()[name]
    resolver = registry().resolver(base_uri=schema["$id"])
    for ref in _refs(schema):
        try:
            resolver.lookup(ref)
        except Unresolvable as e:  # pragma: no cover - the failure message is the point
            pytest.fail(f"{name}: {ref} does not resolve: {e}")


def _patterns(node):
    if isinstance(node, dict):
        if isinstance(node.get("pattern"), str):
            yield node["pattern"]
        for value in node.values():
            yield from _patterns(value)
    elif isinstance(node, list):
        for value in node:
            yield from _patterns(value)


@pytest.mark.parametrize("name", ALL)
def test_patterns_are_portable(name):
    """Anchored, and free of escapes whose meaning differs between ECMA-262, Python and Java."""
    for pattern in _patterns(schemas()[name]):
        assert pattern.startswith("^") and pattern.endswith("$"), pattern
        assert not re.search(r"\\[dDwWsSbB]", pattern), f"non-portable escape in {pattern}"


def test_trailing_newline_is_refused():
    """Python's '$' would let a trailing newline through; the harness's validator must not."""
    check = EcmaValidator({"$ref": f"{BASE_URI}envelope-header.v1.schema.json#/$defs/context"}, registry=registry())
    good = {"form_instance_id": "0b1c6d55-5bd3-4ad7-9a8c-2f1f6f0c9e11", "case_id": "abc",
            "created_at": "2027-01-15T09:00:00.000Z"}
    assert check.is_valid(good)
    assert not check.is_valid(good | {"case_id": "abc\n"}), "case_id with a trailing newline passed"


def test_code_constants_match_the_pattern():
    pattern = re.compile(codes()["code_pattern"].removesuffix("$") + r"\Z")
    assert codes()["code_pattern"] == schemas()["common"]["$defs"]["code"]["pattern"]
    for section in codes().values():
        if isinstance(section, dict):
            for entry in section["codes"]:
                assert pattern.match(entry["code"]), entry


def test_flag_codes_are_the_flagged_submission_codes():
    flagged = {c["code"] for c in codes()["submission"]["codes"] if c["flagged"]}
    assert set(schemas()["inbox-flag.v1"]["properties"]["code"]["enum"]) == flagged


def test_builtin_strategies_match_the_strategy_pattern():
    for modality, actions in strategies()["builtin"].items():
        for strategy in actions.values():
            assert re.fullmatch(r"[a-z0-9._-]{1,64}", strategy), strategy
        assert set(actions) == {"enroll", "verify"}, modality


def test_command_names_agree():
    names = set(schemas()["inbox-command.v1"]["$defs"]["command_name"]["enum"])
    results = {k.removeprefix("result_") for k in schemas()["outbox-command-result.v1"]["$defs"]}
    args = {k.removeprefix("args_") for k in schemas()["inbox-command.v1"]["$defs"] if k.startswith("args_")}
    assert names == results == args
