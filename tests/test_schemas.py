"""The schemas themselves: valid draft 2020-12, resolvable, consistent with the constants."""

import re

import pytest
from jsonschema import Draft202012Validator
from referencing.exceptions import Unresolvable

from support import (
    BASE_URI, code_sections, codes, ecma_regex, known_codes, limits, model_constants, ref_validator, registry,
    schemas, strategies,
)

ALL = sorted(schemas())


@pytest.mark.parametrize("name", ALL)
def test_schema_is_valid_draft_2020_12(name):
    schema = schemas()[name]
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == f"{BASE_URI}{name}.schema.json"
    Draft202012Validator.check_schema(schema)


def _walk(node, key):
    """Every value under `key`, anywhere in a schema."""
    if isinstance(node, dict):
        if key in node:
            yield node[key]
        for value in node.values():
            yield from _walk(value, key)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value, key)


@pytest.mark.parametrize("name", ALL)
def test_every_ref_resolves(name):
    schema = schemas()[name]
    resolver = registry().resolver(base_uri=schema["$id"])
    for ref in _walk(schema, "$ref"):
        try:
            resolver.lookup(ref)
        except Unresolvable as e:  # pragma: no cover - the failure message is the point
            pytest.fail(f"{name}: {ref} does not resolve: {e}")


@pytest.mark.parametrize("name", ALL)
def test_patterns_are_portable(name):
    """Anchored, and free of escapes whose meaning differs between ECMA-262, Python and Java."""
    for pattern in _walk(schemas()[name], "pattern"):
        if isinstance(pattern, str):
            assert pattern.startswith("^") and pattern.endswith("$"), pattern
            assert not re.search(r"\\[dDwWsSbB]", pattern), f"non-portable escape in {pattern}"


def test_trailing_newline_is_refused():
    """Python's '$' would let a trailing newline through; the harness's validator must not."""
    check = ref_validator("common.schema.json#/$defs/case_id")
    assert check.is_valid("abc")
    assert not check.is_valid("abc\n"), "case_id with a trailing newline passed"


def test_an_integer_is_an_integer_token():
    """schemas/README.md: 1.0 doesn't satisfy 'integer' or ver1, though plain JSON Schema would accept it."""
    ver = ref_validator("common.schema.json#/$defs/ver1")
    assert ver.is_valid(1) and not ver.is_valid(1.0) and not ver.is_valid(True)


# --- The header's stages (schemas/README.md, 'From schema errors to codes')


def test_header_stages_carry_their_codes_in_order():
    header = schemas()["envelope-header.v1"]
    names = [entry["$ref"].removeprefix("#/$defs/") for entry in header["allOf"]]
    stages = [header["$defs"][n] for n in names]
    assert [s["x-code"] for s in stages] == [
        "UNSUPPORTED_VERSION", "ENVELOPE_MALFORMED", "UNSUPPORTED_TYPE", "ATTACHMENTS_NOT_SUPPORTED",
        "ENVELOPE_MALFORMED", "CONTEXT_INVALID", "CONSENT_REF_INVALID"]
    steps = [s["x-step"] for s in stages]
    assert steps == sorted(steps) and set(steps) == {6, 10}, "step 6's stages all come before step 10's"
    assert set(header) - {"$schema", "$id", "title", "description", "allOf", "$defs"} == set(), \
        "the header's rules live only in its stages"


# --- Constants (constants/)


def test_code_constants_match_the_pattern():
    pattern = ecma_regex(codes()["code_pattern"])
    assert codes()["code_pattern"] == schemas()["common"]["$defs"]["code"]["pattern"]
    for section in code_sections().values():
        for entry in section["codes"]:
            assert pattern.search(entry["code"]), entry


def test_codes_flagged_at_submission_are_flagged_at_the_vault_too():
    submission = {c["code"]: c["flagged"] for c in code_sections()["submission"]["codes"]}
    for entry in code_sections()["vault_recheck"]["codes"]:
        assert entry["flagged"] == submission[entry["code"]], entry["code"]


def test_header_stage_codes_are_known():
    for stage in schemas()["envelope-header.v1"]["$defs"].values():
        assert stage["x-code"] in known_codes()


def test_builtin_strategies_match_the_strategy_pattern():
    check = ref_validator("common.schema.json#/$defs/strategy_id")
    for modality, actions in strategies()["builtin"].items():
        assert set(actions) == {"enroll", "verify"}, modality
        for strategy in actions.values():
            assert check.is_valid(strategy), strategy


def test_schema_bounds_are_the_published_limits():
    s, lim = schemas(), limits()
    assert s["inbox-action.v1"]["properties"]["envelope"]["maxLength"] == lim["envelope_max_chars"]
    assert s["record-enroll.v1"]["properties"]["templates"]["maxItems"] == lim["templates_max"]
    assert s["record-verify.v1"]["properties"]["samples"]["maxItems"] == lim["templates_max"]
    for name in ("metadata-enroll.v1", "metadata-verify.v1"):
        assert s[name]["properties"]["captures"]["maxItems"] == lim["templates_max"]
    assert s["result.v1"]["properties"]["verify"]["properties"]["pairs"]["maxItems"] == lim["pairs_max"]
    assert lim["pairs_max"] == lim["templates_max"] ** 2


def test_schema_model_roles_are_the_published_roles():
    roles = model_constants()["model_roles"]
    common = schemas()["common"]["$defs"]
    assert common["model_role"]["enum"] == roles
    contained = [c["contains"]["properties"]["role"]["const"] for c in common["model_role_files"]["allOf"]]
    assert contained == roles
    for name in ("manifest.v1", "inbox-command.v1"):
        assert "common.schema.json#/$defs/model_role_files" in list(_walk(schemas()[name], "$ref")), name


# --- Dispatch: every message type and command is wired to its schema (review finding 21)


def _dispatch(allof: list, key: str) -> dict[str, str]:
    """const value -> the $ref its then applies, for each if/then keyed on `key` in an allOf."""
    out = {}
    for entry in allof:
        const = entry.get("if", {}).get("properties", {}).get(key, {}).get("const")
        if const is None:
            continue
        then = entry["then"]
        ref = then.get("$ref") or next(iter(then["properties"].values()))["$ref"]
        assert const not in out, f"{key} {const} dispatched twice"
        out[const] = ref
    return out


def test_every_command_is_wired_to_its_args_and_result():
    inbox, outbox = schemas()["inbox-command.v1"], schemas()["outbox-command-result.v1"]
    known = inbox["$defs"]["known_commands"]["enum"]
    args = _dispatch(inbox["allOf"], "command")
    assert args == {name: f"#/$defs/args_{name}" for name in known}
    assert {k.removeprefix("args_") for k in inbox["$defs"] if k.startswith("args_")} == set(known)
    results = {}
    for entry in outbox["allOf"]:
        props = entry.get("if", {}).get("properties", {})
        if "command" in props:
            results[props["command"]["const"]] = entry["then"]["properties"]["result"]["$ref"]
    assert results == {name: f"#/$defs/result_{name}" for name in known}
    assert {k.removeprefix("result_") for k in outbox["$defs"]} == set(known)


@pytest.mark.parametrize("name,prefix", [("inbox.v1", "inbox-"), ("outbox.v1", "outbox-")])
def test_every_message_type_is_wired_to_its_schema(name, prefix):
    schema = schemas()[name]
    types = schema["properties"]["type"]["enum"]
    wired = _dispatch(schema["allOf"], "type")
    assert set(wired) == set(types)
    for kind, ref in wired.items():
        assert ref == f"{prefix}{kind.replace('_', '-')}.v1.schema.json", (kind, ref)
