"""Shared helpers for the PR1a harness: loading schemas with ECMA-262 pattern semantics, strict JSON."""

from __future__ import annotations

import base64
import functools
import json
import pathlib
import re

import jsonschema
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

REPO = pathlib.Path(__file__).resolve().parents[1]
SCHEMAS = REPO / "schemas"
VECTORS = REPO / "vectors"
CONSTANTS = REPO / "constants"
BASE_URI = "https://github.com/dimagi/identity-protocols/schemas/"


def _ecma_regex(pattern: str) -> re.Pattern:
    """Compile an ECMA-262 pattern for Python.

    Python's '$' also matches just before a final newline, so 'abc\\n' would pass '^[a-z]+$'.
    ECMA-262's '$' (without the m flag) matches only at the end of the string. Our schemas use
    '$' only as a final anchor, so it is translated to '\\Z'.
    """
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + r"\Z"
    return re.compile(pattern)


_compiled = functools.lru_cache(maxsize=None)(_ecma_regex)


def _pattern(validator, patrn, instance, schema):
    if validator.is_type(instance, "string") and not _compiled(patrn).search(instance):
        yield ValidationError(f"{instance!r} does not match {patrn!r}")


EcmaValidator = jsonschema.validators.extend(Draft202012Validator, {"pattern": _pattern})


@functools.cache
def schemas() -> dict[str, dict]:
    """All schemas, keyed by file name without '.schema.json'."""
    return {
        p.name.removesuffix(".schema.json"): json.loads(p.read_text("utf-8"))
        for p in sorted(SCHEMAS.glob("*.schema.json"))
    }


@functools.cache
def registry() -> Registry:
    resources = [(s["$id"], Resource.from_contents(s, default_specification=DRAFT202012)) for s in schemas().values()]
    return Registry().with_resources(resources)


@functools.cache
def validator(name: str) -> EcmaValidator:
    return EcmaValidator(schemas()[name], registry=registry())


def errors(name: str, instance) -> list[ValidationError]:
    return list(validator(name).iter_errors(instance))


def is_valid(name: str, instance) -> bool:
    return not errors(name, instance)


class DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise DuplicateKey(key)
        seen[key] = value
    return seen


def strict_loads(text: str | bytes):
    """json.loads that refuses duplicate keys at any level, and NaN/Infinity."""

    def _bad_constant(name):
        raise ValueError(f"non-JSON constant {name}")

    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_bad_constant)


def b64u_decode(s: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise ValueError("not base64url without padding")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


@functools.cache
def codes() -> dict:
    return json.loads((CONSTANTS / "codes.json").read_text("utf-8"))


@functools.cache
def strategies() -> dict:
    return json.loads((CONSTANTS / "strategies.json").read_text("utf-8"))


def known_codes() -> set[str]:
    return {c["code"] for section in codes().values() if isinstance(section, dict) for c in section["codes"]}
