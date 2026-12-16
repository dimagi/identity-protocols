"""The test-only vectors package: what a runner (P2a, V1c) reads."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import identity_protocols_vectors as vectors

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


def test_a_source_checkout_reads_the_vectors_directory():
    assert vectors.data_dir() == VECTORS


def test_index_checks_the_format_version():
    assert vectors.index()["format_version"] == vectors.FORMAT_VERSION


def test_index_refuses_a_format_version_it_doesnt_know(monkeypatch, tmp_path):
    (tmp_path / "index.json").write_text(json.dumps({"format_version": vectors.FORMAT_VERSION + 1}))
    monkeypatch.setattr(vectors, "data_dir", lambda: tmp_path)
    with pytest.raises(RuntimeError):
        vectors.index()


def test_select_filters_by_kind_party_and_group():
    index = vectors.index()["vectors"]
    assert len(vectors.select()) == len(index)
    pure = vectors.select(kind="pure")
    assert pure and all(v["kind"] == "pure" and list(v["expect"]) == ["library"] for v in pure)
    vault = vectors.select(kind="scenario", party="vault")
    assert vault and all("vault" in v["expect"] for v in vault)
    assert all(v["group"] == "ids" for v in vectors.select(group="ids"))


def test_load_reads_one_vector_afresh():
    path = vectors.index()["vectors"][0]["path"]
    vectors.load(path).clear()
    assert vectors.load(path)["id"]


def test_the_transport_key_is_labelled_test_only():
    assert vectors.transport_test_keys()["warning"].startswith("TEST ONLY")
