"""The reference matcher, vectors/matching.py, that scenario runners may reuse."""

import sys

import pytest

from support import VECTORS, is_valid

sys.path.insert(0, str(VECTORS))
import matching  # noqa: E402


@pytest.mark.parametrize("expected,actual,result", [
    ({"$type": "number"}, 0.5, True),
    ({"$type": "number"}, 3, True),
    ({"$type": "number"}, True, False),
    ({"$type": "integer"}, 3, True),
    ({"$type": "integer"}, 3.0, False),
    ({"$type": "string"}, "", True),
    ({"$type": "string"}, None, False),
    ({"$type": "null"}, None, True),
    ({"$in": ["match", "no_match"]}, "no_match", True),
    ({"$in": ["match", "no_match"]}, "maybe", False),
    ({"$in": [1]}, True, False),
    ({"code": None}, {"code": None, "extra": 1}, True),
    ({"code": None}, {}, False),
    ({"a": {"b": 1}}, {"a": {"b": 1, "c": 2}}, True),
    ({"a": [1, 2]}, {"a": [1, 2, 3]}, False),
    ({"a": [1, 2]}, {"a": [2, 1]}, False),
    ({"x": 1}, {"x": 1.0}, True),
    ({"x": 0}, {"x": False}, False),
])
def test_matches(expected, actual, result):
    assert matching.matches(expected, actual) is result


def test_unknown_type_name_is_an_error():
    with pytest.raises(ValueError):
        matching.matches({"$type": "float"}, 1.0)


def test_messages_match_in_any_order_unless_ordered():
    expected = [{"type": "a"}, {"type": "b"}]
    assert matching.match_messages(expected, [{"type": "b"}, {"type": "a"}])
    assert not matching.match_messages(expected, [{"type": "b"}, {"type": "a"}], ordered=True)
    assert not matching.match_messages(expected, [{"type": "a"}])
    assert not matching.match_messages(expected, [{"type": "a"}, {"type": "a"}])


def test_unordered_matching_backtracks():
    """A greedy match would pair the general expectation with the specific message and fail."""
    expected = [{"type": "r"}, {"type": "r", "code": "X"}]
    actual = [{"type": "r", "code": "X"}, {"type": "r", "code": "Y"}]
    assert matching.match_messages(expected, actual)


def test_check_step_requires_emitted_messages_to_validate():
    """A matching message that its schema refuses still fails: a pairs entry without a score."""
    expected = [{"ver": 1, "type": "action_result", "action_id": "uk-1-k3f9q2abcd-1b4e28ba-2fa1-41d2-883f-0016d3cca427"}]
    emitted = [dict(expected[0], result={"ver": 1, "action_id": expected[0]["action_id"], "type": "verify",
                                         "vault_key": expected[0]["action_id"], "status": "ok", "code": None,
                                         "processed_at": "2027-01-15T09:00:00.000Z", "model_sha256": "0" * 64,
                                         "verify": {"decision": "match", "score": 0.5, "threshold": 0.5,
                                                    "pairs": [{"sample": 0}]}})]
    assert matching.match_messages(expected, emitted)
    problems = matching.check_step(expected, emitted, validate=lambda m: is_valid("outbox.v1", m))
    assert problems and "validate" in problems[0]
    emitted[0]["result"]["verify"]["pairs"] = [{"sample": 0, "score": 0.5}]
    assert matching.check_step(expected, emitted, validate=lambda m: is_valid("outbox.v1", m)) == []


def test_same_items_ignores_order_but_not_count():
    assert matching.same_items([{"a": 1}, {"a": 2}], [{"a": 2}, {"a": 1}])
    assert not matching.same_items([{"a": 1}], [{"a": 1}, {"a": 1}])
