"""The packaged schemas and constants: found from a source checkout, and handed out as copies or
read-only views so no caller can change what another sees."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from identity_protocols.resources import constant, constants_dir, data_root, limits, schemas_dir

REPO = Path(__file__).resolve().parents[1]


def test_a_source_checkout_reads_the_repository_root():
    assert data_root() == REPO
    assert (schemas_dir(), constants_dir()) == (REPO / "schemas", REPO / "constants")


def test_constant_is_a_copy():
    codes = constant("codes")
    codes.clear()
    assert constant("codes") == json.loads((REPO / "constants" / "codes.json").read_text("utf-8"))


def test_limits_are_read_only_with_ranges_as_tuples():
    lim = limits()
    with pytest.raises(TypeError):
        lim["json_max_depth"] = 10_000
    assert lim["threshold_range"] == (-1, 1) and lim["json_max_depth"] == 32
