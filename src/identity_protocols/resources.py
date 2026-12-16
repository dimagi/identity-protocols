"""The schemas and constants this library was built and tested against.

An installed wheel carries them inside the package, under ``_data``. A source checkout (an editable
install, or the repository's own tests) reads them from the repository root, where every
implementation reads them. The test vectors aren't packaged here: they carry a TEST-ONLY key.
"""

from __future__ import annotations

import functools
from pathlib import Path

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
