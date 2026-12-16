"""The reference matcher for scenario expectations (vectors/README.md, 'Matching').

A Python runner (P2a, V1c) imports it from the test-only package, as
``from identity_protocols_vectors import matching``; any other runner may port it. It has no
dependencies. Schema validation of what a party emits is the runner's, through the `validate`
callback, because the rule is part of matching: every message a party emits must validate against
inbox.v1 (PersonalID) or outbox.v1 (the vault), whether or not an expectation names it.
"""

from __future__ import annotations

from typing import Callable

JSON_TYPES = ("null", "boolean", "integer", "number", "string", "array", "object")
MATCHER_KEYS = ("$type", "$in")


def is_matcher(node) -> bool:
    return isinstance(node, dict) and len(node) == 1 and next(iter(node)) in MATCHER_KEYS


def json_type_of(value, json_type: str) -> bool:
    """JSON Schema's type names. 'integer' is an integer token (Python int); 'number' is any number;
    neither matches a boolean."""
    if json_type not in JSON_TYPES:
        raise ValueError(f"unknown $type {json_type!r}")
    if json_type == "null":
        return value is None
    if json_type == "boolean":
        return isinstance(value, bool)
    if isinstance(value, bool):
        return False
    if json_type == "integer":
        return isinstance(value, int)
    if json_type == "number":
        return isinstance(value, (int, float))
    return isinstance(value, {"string": str, "array": list, "object": dict}[json_type])


def json_equal(a, b) -> bool:
    """JSON equality: numbers by value, but a boolean is never a number."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return type(a) is type(b) and a == b


def matches(expected, actual) -> bool:
    """Whether an actual value matches an expected one.

    - A matcher, {"$type": T} or {"$in": [...]}, matches any value of JSON type T, or any value equal
      to one listed.
    - An object matches when every key it lists is present in the actual object and matches. Keys it
      doesn't list are unconstrained.
    - A list matches a list of the same length, element by element, in order.
    - Anything else matches by JSON equality, so "code": null requires a code key whose value is null.
    """
    if is_matcher(expected):
        (key, value), = expected.items()
        if key == "$type":
            return json_type_of(actual, value)
        return any(json_equal(option, actual) for option in value)
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(k in actual and matches(v, actual[k]) for k, v in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(
            matches(e, a) for e, a in zip(expected, actual, strict=True))
    return json_equal(expected, actual)


def match_messages(expected: list, actual: list, *, ordered: bool = False) -> bool:
    """A step's messages: exactly as many as expected, each matched once; in order if `ordered`."""
    if len(expected) != len(actual):
        return False
    if ordered:
        return all(matches(e, a) for e, a in zip(expected, actual, strict=True))

    def assign(i: int, used: frozenset) -> bool:
        if i == len(expected):
            return True
        return any(j not in used and matches(expected[i], a) and assign(i + 1, used | {j})
                   for j, a in enumerate(actual))

    return assign(0, frozenset())


def check_step(expected_messages: list, emitted: list, *, ordered: bool = False,
               validate: Callable[[dict], bool] | None = None) -> list[str]:
    """Problems with one step's emitted messages (sends or outbox); empty when they pass."""
    problems = []
    if validate is not None:
        problems += [f"message {i} doesn't validate: {m.get('type')}" for i, m in enumerate(emitted) if not validate(m)]
    if not match_messages(expected_messages, emitted, ordered=ordered):
        problems.append(f"expected {len(expected_messages)} message(s){' in order' if ordered else ''}, "
                        f"got {len(emitted)} that don't match")
    return problems


def same_items(expected: list, actual: list) -> bool:
    """For pending, flagged and flags: the same items, each once, in any order."""
    return len(expected) == len(actual) and match_messages(expected, actual)
