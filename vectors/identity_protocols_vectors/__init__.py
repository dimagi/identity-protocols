"""TEST ONLY: the identity protocol's test vectors, for a runner (vectors/README.md).

Install it in a test dependency group only, pinned to the same commit as identity-protocols: it carries
the TEST-ONLY transport key that opens the envelopes. P2a and V1c read their party's scenarios here:

    import identity_protocols_vectors as vectors
    from identity_protocols_vectors import matching  # the reference matcher

    for vector in vectors.select(kind="scenario", party="vault"):
        ...

Every accessor reads the files afresh, so no caller can change what another sees.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path

__version__ = "0.1.1"

FORMAT_VERSION = 1  # the vector file shape this package reads


@functools.cache
def data_dir() -> Path:
    """The directory holding index.json, test-keys.json, pure/ and scenario/."""
    packaged = Path(__file__).resolve().parent / "_data"
    if packaged.is_dir():
        return packaged
    source = Path(__file__).resolve().parents[1]
    if (source / "index.json").is_file():
        return source
    raise RuntimeError("identity_protocols_vectors can't find its vectors: the install is incomplete")


def index() -> dict:
    """vectors/index.json. Raises ``RuntimeError`` for a format_version this package doesn't know, as a
    runner must (vectors/README.md, "Rules for a runner")."""
    document = json.loads((data_dir() / "index.json").read_text("utf-8"))
    if document.get("format_version") != FORMAT_VERSION:
        raise RuntimeError(f"vector format_version {document.get('format_version')!r} isn't {FORMAT_VERSION}")
    return document


def load(path: str) -> dict:
    """One vector, by its index path (such as 'pure/ids/ids-uk1-valid.json')."""
    return json.loads((data_dir() / path).read_text("utf-8"))


def select(*, kind: str | None = None, party: str | None = None, group: str | None = None) -> list[dict]:
    """The vectors that match every filter given, in index order: ``kind`` is 'pure' or 'scenario';
    ``party`` is 'library', 'personalid' or 'vault'. It doesn't filter by ``requires``: skip a scenario
    until the units it requires of your party have landed (vectors/README.md)."""
    return [load(entry["path"]) for entry in index()["vectors"]
            if (kind is None or entry["kind"] == kind)
            and (party is None or party in entry["parties"])
            and (group is None or entry["group"] == group)]


def transport_test_keys() -> dict:
    """test-keys.json: the TEST-ONLY transport key pair that opens the envelopes."""
    return json.loads((data_dir() / "test-keys.json").read_text("utf-8"))
