"""The packaged schemas and constants, found from a source checkout."""

from __future__ import annotations

from pathlib import Path

from identity_protocols.resources import constants_dir, data_root, schemas_dir

REPO = Path(__file__).resolve().parents[1]


def test_a_source_checkout_reads_the_repository_root():
    assert data_root() == REPO
    assert (schemas_dir(), constants_dir()) == (REPO / "schemas", REPO / "constants")
