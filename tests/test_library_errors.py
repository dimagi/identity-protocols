"""The codes the library raises: each a named constant, each in constants/codes.json."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import identity_protocols
from identity_protocols.errors import Code, IdError, ProtocolError
from support import known_codes

SOURCE = Path(identity_protocols.__file__).parent
RAISERS = {"ProtocolError", "IdError"}


def test_every_code_is_published():
    assert {code.value for code in Code} <= known_codes()
    assert all(code.name == code.value for code in Code)


def _raised_codes():
    """(module, the first argument's source) for each ProtocolError or IdError the library constructs."""
    for path in sorted(SOURCE.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) in RAISERS:
                yield path.name, ast.unparse(node.args[0])


def test_every_raise_names_its_code_through_the_constants():
    """A code is ``Code.NAME``, or a header stage's x-code, which ProtocolError checks against Code; never
    a bare string, which a typo would turn into an unpublished code."""
    raised = list(_raised_codes())
    assert raised
    for module, code in raised:
        if code.startswith("Code."):
            assert code.removeprefix("Code.") in Code.__members__, (module, code)
        else:
            assert (module, code) == ("envelope.py", "stage.code"), "a code passed some other way"


def test_an_unpublished_code_is_a_programming_error():
    with pytest.raises(ValueError):
        ProtocolError("NOT_A_CODE")


def test_the_message_is_the_code_alone():
    error = IdError(Code.ID_MALFORMED, 1)
    assert (str(error), error.args, error.code) == ("ID_MALFORMED (step 1)", ("ID_MALFORMED",), "ID_MALFORMED")
    assert str(ProtocolError("ID_NOT_OWNED")) == "ID_NOT_OWNED"
