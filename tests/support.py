"""Shared helpers for the tests: the repository's paths, the published schemas and constants, the
vectors, and the TEST-ONLY transport key as an unwrap callback.

Strict JSON, canonical base64url and the validator rules are the library's (identity_protocols), so the
repository has one Python checker; PR1c is the independent second implementation. The expectations come
from tools/generate_vectors.py, which shares no code with either.
"""

from __future__ import annotations

import functools
import json
import pathlib

from cryptography.hazmat.primitives import serialization
from jsonschema import ValidationError

from identity_protocols import schemas as library_schemas
from identity_protocols.encoding import b64url_decode
from identity_protocols.envelope import OAEP_SHA_256, UnwrapError
from identity_protocols.resources import constant
from identity_protocols.schemas import schema, schema_names

REPO = pathlib.Path(__file__).resolve().parents[1]
VECTORS = REPO / "vectors"


@functools.cache
def schemas() -> dict[str, dict]:
    """All schemas, keyed by file name without '.schema.json'."""
    return {name: schema(name) for name in schema_names()}


def registry():
    return library_schemas._registry()


def errors(name: str, instance) -> list[ValidationError]:
    """Every validation error, for a test's failure message. The library itself only answers yes or no."""
    return list(library_schemas._validator(name, None).iter_errors(instance))


def codes() -> dict:
    return constant("codes")


def strategies() -> dict:
    return constant("strategies")


def model_constants() -> dict:
    return constant("model")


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
