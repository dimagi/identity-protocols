"""Shared helpers for the tests: schemas with the validator rules of schemas/README.md, strict JSON,
canonical base64url, the published constants, the vectors, and the TEST-ONLY transport key as an unwrap
callback."""

from __future__ import annotations

import base64
import binascii
import functools
import json
import math
import pathlib
import re

import jsonschema
from cryptography.hazmat.primitives import serialization
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry
from referencing.jsonschema import DRAFT202012

from identity_protocols.encoding import b64url_decode
from identity_protocols.envelope import OAEP_SHA_256, UnwrapError

REPO = pathlib.Path(__file__).resolve().parents[1]
SCHEMAS = REPO / "schemas"
VECTORS = REPO / "vectors"
CONSTANTS = REPO / "constants"
BASE_URI = "https://github.com/dimagi/identity-protocols/schemas/"


def ecma_regex(pattern: str) -> re.Pattern:
    """Compile an ECMA-262 pattern for Python.

    Python's '$' also matches just before a final newline, so 'abc\\n' would pass '^[a-z]+$'.
    ECMA-262's '$' (without the m flag) matches only at the end of the string. Our schemas use
    '$' only as a final anchor, so it is translated to '\\Z'.
    """
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + r"\Z"
    return re.compile(pattern)


_compiled = functools.lru_cache(maxsize=None)(ecma_regex)


def _pattern(validator, patrn, instance, schema):
    if validator.is_type(instance, "string") and not _compiled(patrn).search(instance):
        yield ValidationError(f"{instance!r} does not match {patrn!r}")


def _is_integer(checker, instance) -> bool:
    """An integer is an integer token: 1.0 (a JSON number with a fraction) is not one."""
    return isinstance(instance, int) and not isinstance(instance, bool)


_TYPES = Draft202012Validator.TYPE_CHECKER.redefine("integer", _is_integer)
EcmaValidator = jsonschema.validators.extend(Draft202012Validator, {"pattern": _pattern}, type_checker=_TYPES)


@functools.cache
def schemas() -> dict[str, dict]:
    """All schemas, keyed by file name without '.schema.json'."""
    return {
        p.name.removesuffix(".schema.json"): json.loads(p.read_text("utf-8"))
        for p in sorted(SCHEMAS.glob("*.schema.json"))
    }


@functools.cache
def registry() -> Registry:
    """Every schema, without its $schema: jsonschema picks the validator for a referenced schema by its
    $schema, which would be the stock draft 2020-12 one, without the rules above. Every schema here is
    draft 2020-12, so leaving it out keeps EcmaValidator across each $ref."""
    return Registry().with_resources(
        (s["$id"], DRAFT202012.create_resource({k: v for k, v in s.items() if k != "$schema"}))
        for s in schemas().values()
    )


@functools.cache
def validator(name: str) -> EcmaValidator:
    return EcmaValidator(schemas()[name], registry=registry())


@functools.cache
def ref_validator(ref: str) -> EcmaValidator:
    """A validator for one subschema, such as 'envelope-header.v1.schema.json#/$defs/structure'."""
    return EcmaValidator({"$ref": BASE_URI + ref}, registry=registry())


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


def _bad_constant(name):
    raise ValueError(f"non-JSON constant {name}")


def _finite(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("a number too large to be finite")
    return value


def _depth(text: str) -> int:
    """The deepest nesting of arrays and objects, outside strings."""
    depth = deepest = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


def _no_surrogates(value) -> None:
    if isinstance(value, str):
        value.encode("utf-8")  # a lone surrogate raises UnicodeEncodeError, a ValueError
    elif isinstance(value, dict):
        for key, item in value.items():
            _no_surrogates(key)
            _no_surrogates(item)
    elif isinstance(value, list):
        for item in value:
            _no_surrogates(item)


def strict_loads(data: str | bytes):
    """Parse JSON as schemas/README.md's strict-JSON rule says: no duplicate key at any level; no NaN,
    Infinity or overflowed number; at most limits.json's json_max_depth levels of nesting; no lone
    surrogate; and bytes must be UTF-8 without a byte-order mark."""
    if isinstance(data, bytes):
        if data.startswith(b"\xef\xbb\xbf"):
            raise ValueError("byte-order mark")
        data = data.decode("utf-8")  # strict: invalid UTF-8 raises
    if _depth(data) > limits()["json_max_depth"]:
        raise ValueError("too deeply nested")
    try:
        value = json.loads(data, object_pairs_hook=_no_duplicates, parse_constant=_bad_constant,
                           parse_float=_finite)
    except RecursionError:
        raise ValueError("too deeply nested") from None
    _no_surrogates(value)
    return value


def b64u_decode(s: str) -> bytes:
    """Decode canonical base64url without padding: one encoding per byte string, so non-zero pad bits
    in the last character are refused."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise ValueError("not base64url without padding")
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except binascii.Error as e:
        raise ValueError(str(e)) from e
    if b64u_encode(raw) != s:
        raise ValueError("non-canonical base64url")
    return raw


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _constant(name: str) -> dict:
    return json.loads((CONSTANTS / f"{name}.json").read_text("utf-8"))


@functools.cache
def codes() -> dict:
    return _constant("codes")


@functools.cache
def strategies() -> dict:
    return _constant("strategies")


@functools.cache
def limits() -> dict:
    """The published limits, as name -> value."""
    return {k: v["value"] for k, v in _constant("limits").items() if isinstance(v, dict)}


@functools.cache
def model_constants() -> dict:
    return _constant("model")


def code_sections() -> dict[str, dict]:
    return {name: section for name, section in codes().items() if isinstance(section, dict)}


def known_codes() -> set[str]:
    return {c["code"] for section in code_sections().values() for c in section["codes"]}


def flagged_codes(*sections: str) -> set[str]:
    return {c["code"] for s in sections for c in code_sections()[s]["codes"] if c.get("flagged")}


def submission_codes() -> dict[str, dict]:
    return {c["code"]: c for c in code_sections()["submission"]["codes"]}


# --- The vectors, read from the checkout


def _read(path: pathlib.Path) -> dict:
    return json.loads(path.read_text("utf-8"))


def pure_vectors(operation: str | None = None) -> list[dict]:
    vectors = [_read(p) for p in sorted((VECTORS / "pure").rglob("*.json"))]
    return [v for v in vectors if operation is None or v["inputs"]["operation"] == operation]


def scenario_vectors() -> list[dict]:
    return [_read(p) for p in sorted((VECTORS / "scenario").rglob("*.json"))]


# --- The TEST-ONLY transport key


@functools.cache
def transport_key():
    keys = _read(VECTORS / "test-keys.json")["keys"]
    return serialization.load_der_private_key(b64url_decode(keys["test-transport"]["private_key_pkcs8"]), None)


def transport_public_spki() -> bytes:
    return transport_key().public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)


def unwrap_with_test_key(kid: str, encrypted_key: bytes) -> bytes:
    """An unwrap callback over the TEST-ONLY key, as the vault's local provider would supply one."""
    try:
        return transport_key().decrypt(encrypted_key, OAEP_SHA_256)
    except ValueError:
        raise UnwrapError from None
