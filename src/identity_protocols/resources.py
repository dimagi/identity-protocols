"""The schemas and constants this library was built and tested against.

An installed wheel carries them inside the package, under ``_data``. A source checkout (an editable
install, or the repository's own tests) reads them from the repository root, where every
implementation reads them. The test vectors aren't packaged here: they carry a TEST-ONLY key.

The accessors hand out copies or read-only views, so no caller can change what another sees.
"""

from __future__ import annotations

import copy
import functools
import json
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

DATA_DIRS = ("schemas", "constants")


@functools.cache
def data_root() -> Path:
    """The directory holding schemas/ and constants/."""
    packaged = Path(__file__).resolve().parent / "_data"
    if packaged.is_dir():
        return packaged
    source = Path(__file__).resolve().parents[2]
    if all((source / name).is_dir() for name in DATA_DIRS):
        return source
    raise RuntimeError("identity_protocols can't find its schemas and constants: the install is incomplete")


def schemas_dir() -> Path:
    return data_root() / "schemas"


def constants_dir() -> Path:
    return data_root() / "constants"


@functools.cache
def _constant(name: str) -> dict:
    return json.loads((constants_dir() / f"{name}.json").read_text("utf-8"))


def constant(name: str) -> dict:
    """A file in constants/, such as 'codes' or 'limits', parsed. A copy: changing it changes nothing else."""
    return copy.deepcopy(_constant(name))


@functools.cache
def limits() -> Mapping:
    """constants/limits.json as a read-only name -> value mapping (a range is a tuple)."""
    return MappingProxyType({
        name: tuple(entry["value"]) if isinstance(entry["value"], list) else entry["value"]
        for name, entry in _constant("limits").items() if isinstance(entry, dict)
    })


def model_roles() -> tuple[str, ...]:
    """The roles model_sha256 covers, in the order constants/model.json lists them."""
    return tuple(_constant("model")["model_roles"])
