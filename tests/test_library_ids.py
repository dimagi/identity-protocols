"""The ID-scheme loop (05 §1.3): uk-1's roles, and a new scheme registered without touching the loop."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

import pytest

from identity_protocols.actions import ActionType
from identity_protocols.errors import IdError
from identity_protocols.ids import (
    DEFAULT_REGISTRY, ParsedId, Role, SchemeRegistry, SubmissionContext, check_id, default_registry, parse_id,
    passes_step1,
)
from identity_protocols.schemas import is_valid, schema
from support import pure_vectors

OWNER, OTHER = "k3f9q2abcd", "m7wx4trs2e"
UUID = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
ID = f"uk-1-{OWNER}-{UUID}"
UK1 = ["uk-1"]


class Seats:
    """A test scheme, like 02 §2.6's server-issued seats: 'tst-1-<seat number>', valid only for a seat
    the context says was issued to the submitter."""

    name = "tst-1"

    def parse(self, body: str) -> tuple[str, Mapping[str, str]]:
        if not re.fullmatch(r"seat-[0-9]{4}", body):
            raise ValueError("not a seat")
        return body, {"seat": body}

    def inputs(self, parsed: ParsedId, role: Role, context: SubmissionContext) -> Mapping[str, Any]:
        return {"issued": context.extra.get("seats_issued", ())}

    def check(self, parsed: ParsedId, inputs: Mapping[str, Any]) -> bool:
        return parsed.fields["seat"] in inputs["issued"]


def test_uk1_parses_into_its_slug_and_fields():
    parsed = parse_id(ID, UK1)
    assert (parsed.scheme, parsed.slug, dict(parsed.fields)) == ("uk-1", UUID, {"uaid": OWNER, "uuid": UUID})


@pytest.mark.parametrize("role", [Role.ACTION_ID, Role.VAULT_KEY_CREATED])
def test_an_action_id_or_new_vault_key_must_embed_the_submitters_uaid(role):
    assert check_id(ID, role, SubmissionContext(OWNER), UK1).slug == UUID
    with pytest.raises(IdError) as raised:
        check_id(ID, role, SubmissionContext(OTHER), UK1)
    assert (raised.value.code, raised.value.step) == ("ID_NOT_OWNED", 5)


def test_a_referenced_vault_key_is_any_members_to_use():
    assert check_id(ID, Role.VAULT_KEY_REFERENCED, SubmissionContext(OTHER), UK1).slug == UUID


def test_the_vault_key_role_follows_the_action_type():
    assert Role.for_vault_key("enroll") is Role.VAULT_KEY_CREATED
    assert Role.for_vault_key("verify") is Role.for_vault_key("delete") is Role.VAULT_KEY_REFERENCED


@pytest.mark.parametrize("action_type", ["enrol", "Enroll", "", None])
def test_any_other_action_type_fails_closed(action_type):
    """A typo must not skip the ownership check by passing for a referenced key."""
    with pytest.raises(ValueError):
        Role.for_vault_key(action_type)


def test_the_action_types_are_the_schemas():
    assert [t.value for t in ActionType] == schema("common")["$defs"]["action_type"]["enum"]


def test_a_scheme_that_cant_settle_ownership_fails_closed():
    parsed = parse_id(ID, UK1)
    uk1 = DEFAULT_REGISTRY.get("uk-1")
    assert not uk1.check(parsed, {})
    assert not uk1.check(parsed, {"owner_check": True})


def test_allowed_schemes_must_be_a_collection_of_tokens():
    """'uk-1' as a string would allow any scheme whose token is a substring of it."""
    with pytest.raises(TypeError):
        parse_id(ID, "uk-1")
    with pytest.raises(TypeError):
        check_id(ID, Role.ACTION_ID, SubmissionContext(OWNER), "uk-1")


@pytest.mark.parametrize("vector", pure_vectors("parse_id"), ids=lambda v: v["id"])
def test_step1_agrees_with_the_schemas_composite_id(vector):
    id_ = vector["inputs"]["id"]
    assert passes_step1(id_) == is_valid("common", id_, definition="composite_id")


def test_a_scheme_registers_without_touching_the_loop():
    registry = default_registry()
    registry.register(Seats())
    context = SubmissionContext(OWNER, extra={"seats_issued": ("seat-0042",)})
    parsed = check_id("tst-1-seat-0042", Role.ACTION_ID, context, ["uk-1", "tst-1"], registry)
    assert (parsed.scheme, parsed.slug) == ("tst-1", "seat-0042")
    with pytest.raises(IdError) as raised:
        check_id("tst-1-seat-0043", Role.ACTION_ID, context, ["uk-1", "tst-1"], registry)
    assert raised.value.code == "ID_NOT_OWNED"
    with pytest.raises(IdError) as raised:
        parse_id("tst-1-seat-42", ["tst-1"], registry)
    assert (raised.value.code, raised.value.step) == ("ID_MALFORMED", 3)
    assert check_id(ID, Role.ACTION_ID, context, ["uk-1", "tst-1"], registry).scheme == "uk-1"


def test_a_registered_scheme_still_needs_the_applications_allowance():
    registry = default_registry()
    registry.register(Seats())
    with pytest.raises(IdError) as raised:
        parse_id("tst-1-seat-0042", UK1, registry)
    assert (raised.value.code, raised.value.step) == ("ID_SCHEME_UNKNOWN", 2)


def test_registering_elsewhere_leaves_the_default_registry_alone():
    default_registry().register(Seats())
    assert "tst-1" not in DEFAULT_REGISTRY.names()
    with pytest.raises(IdError):
        parse_id("tst-1-seat-0042", ["tst-1"])


def test_the_default_registry_cant_change():
    with pytest.raises(RuntimeError):
        DEFAULT_REGISTRY.register(Seats())
    assert DEFAULT_REGISTRY.names() == {"uk-1"}


def test_a_registry_refuses_a_duplicate_or_a_bad_name():
    registry = SchemeRegistry([Seats()])
    with pytest.raises(ValueError):
        registry.register(Seats())
    bad = Seats()
    bad.name = "TST-1"
    with pytest.raises(ValueError):
        registry.register(bad)


def test_an_id_error_says_its_code_and_step_but_not_the_id():
    with pytest.raises(IdError) as raised:
        parse_id("uk-1-" + "x" * 70, UK1)
    assert str(raised.value) == "ID_MALFORMED (step 1)" and "xxx" not in repr(raised.value)
