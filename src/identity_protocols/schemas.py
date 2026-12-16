"""Validate documents against the published schemas, with the validator rules of schemas/README.md.

Three rules differ from an off-the-shelf draft 2020-12 validator:
- a pattern's final ``$`` means the end of the string (ECMA-262), where Python's ``re`` would also
  match before a final newline;
- ``integer`` means an integer token, so ``1.0`` (parsed as a ``float``) is not one;
- an ``object`` is any ``Mapping``, so a read-only view validates as the dict it wraps.

Validate only what ``encoding.loads`` parsed: the strict-JSON rules are the parser's, not a schema's.

jsonschema's own validation errors quote the instance, which may be a decrypted template, so nothing
here hands them out: ``is_valid`` answers yes or no, and callers raise a ``ProtocolError``.
"""

from __future__ import annotations

import copy
import functools
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

import jsonschema
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry
from referencing.jsonschema import DRAFT202012

from .encoding import is_json_integer
from .resources import schemas_dir

BASE_URI = "https://github.com/dimagi/identity-protocols/schemas/"
HEADER = "envelope-header.v1"
PARSE_STEP = 6  # 07 §3.3: the header's stages that parse_header runs
CONTEXT_STEP = 10  # 07 §3.3: the stages check_context runs, after the ID loop


@functools.cache
def ecma_regex(pattern: str) -> re.Pattern:
    """Compile an ECMA-262 pattern for Python: a final ``$`` becomes ``\\Z``."""
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + r"\Z"
    return re.compile(pattern)


def _pattern(validator, pattern, instance, schema):
    if validator.is_type(instance, "string") and not ecma_regex(pattern).search(instance):
        yield ValidationError("does not match its pattern")


_TYPES = Draft202012Validator.TYPE_CHECKER.redefine_many({
    "integer": lambda checker, instance: is_json_integer(instance),
    "object": lambda checker, instance: isinstance(instance, Mapping),
})
_Validator = jsonschema.validators.extend(Draft202012Validator, {"pattern": _pattern}, type_checker=_TYPES)


@functools.cache
def _schemas() -> dict[str, dict]:
    return {
        path.name.removesuffix(".schema.json"): json.loads(path.read_text("utf-8"))
        for path in sorted(schemas_dir().glob("*.schema.json"))
    }


def schema_names() -> tuple[str, ...]:
    """Every published schema's name: its file name without '.schema.json'."""
    return tuple(_schemas())


def schema(name: str) -> dict:
    """A published schema, such as 'result.v1'. A copy: changing it changes nothing else."""
    return copy.deepcopy(_schemas()[name])


@functools.cache
def _registry() -> Registry:
    """Every schema, without its ``$schema``: jsonschema picks the validator for a referenced schema by its
    ``$schema``, which would be the stock draft 2020-12 validator, without this module's rules. Every
    schema here is draft 2020-12, so leaving it out keeps ``_Validator`` across each ``$ref``."""
    return Registry().with_resources(
        (s["$id"], DRAFT202012.create_resource({k: v for k, v in s.items() if k != "$schema"}))
        for s in _schemas().values()
    )


@functools.cache
def _validator(name: str, definition: str | None) -> _Validator:
    reference = f"{BASE_URI}{name}.schema.json" + (f"#/$defs/{definition}" if definition else "")
    return _Validator({"$ref": reference}, registry=_registry())


def is_valid(name: str, instance, *, definition: str | None = None) -> bool:
    """Whether ``instance`` is valid against the schema ``name`` ('result.v1'), or against one of its
    ``$defs`` ('inbox-command.v1', definition='wrapper'). Parse the instance with ``encoding.loads``
    first: a schema can't see a duplicate key."""
    return _validator(name, definition).is_valid(instance)


@dataclass(frozen=True)
class Stage:
    """One stage of the envelope header (schemas/README.md, "From schema errors to codes")."""

    name: str
    code: str
    step: int

    def passes(self, header: Mapping) -> bool:
        return is_valid(HEADER, header, definition=self.name)


@functools.cache
def header_stages() -> tuple[Stage, ...]:
    """The header's stages in order, with the code (x-code) and 07 §3.3 step (x-step) each gives."""
    header = _schemas()[HEADER]
    stages = []
    for entry in header["allOf"]:
        name = entry["$ref"].removeprefix("#/$defs/")
        definition = header["$defs"][name]
        stages.append(Stage(name, definition["x-code"], definition["x-step"]))
    return tuple(stages)


def first_failing_stage(header: Mapping, step: int | None = None) -> Stage | None:
    """The first stage the header fails, of one step's stages or, with no step, of them all.

    Raises ``ValueError`` for a step no stage carries, so a renumbered schema can't silently pass
    every header."""
    if step is not None and all(stage.step != step for stage in header_stages()):
        raise ValueError(f"no header stage carries step {step}")
    return next((s for s in header_stages() if step in (None, s.step) and not s.passes(header)), None)
