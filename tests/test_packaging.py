"""The wheel carries the library and the schemas and constants it was tested against, and works from
them alone, with no test data."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import identity_protocols
from identity_protocols.resources import DATA_DIRS

REPO = Path(__file__).resolve().parents[1]


def _build(project: Path, out: Path, name: str) -> Path:
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("building a wheel needs uv")
    run = subprocess.run([uv, "build", "--wheel", "--out-dir", str(out), str(project)], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    (path,) = out.glob(f"{name}-*.whl")
    return path


def _names(wheel: Path) -> set[str]:
    with zipfile.ZipFile(wheel) as archive:
        return set(archive.namelist())


def _metadata(wheel: Path) -> str:
    with zipfile.ZipFile(wheel) as archive:
        (name,) = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA")]
        return archive.read(name).decode()


def _probe(wheel: Path, where: Path, code: str) -> list[str]:
    """Run code with only the extracted wheel ahead of the environment, and return its output lines."""
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(where)
    run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=where,
                         env=dict(os.environ, PYTHONPATH=str(where)))
    assert run.returncode == 0, run.stderr
    return run.stdout.splitlines()


def _files(directory: Path) -> list[Path]:
    return [p for p in directory.rglob("*") if p.is_file() and "__pycache__" not in p.parts]


@pytest.fixture(scope="module")
def wheel(tmp_path_factory) -> Path:
    return _build(REPO, tmp_path_factory.mktemp("dist"), "identity_protocols")


def test_the_wheel_carries_every_module_and_data_file(wheel):
    names = _names(wheel)
    for module in (REPO / "src" / "identity_protocols").glob("*.py"):
        assert f"identity_protocols/{module.name}" in names
    for directory in DATA_DIRS:
        for path in _files(REPO / directory):
            assert f"identity_protocols/_data/{path.relative_to(REPO).as_posix()}" in names, path


def test_the_wheel_carries_no_test_data(wheel):
    names = _names(wheel)
    assert not [n for n in names if "vectors" in n or "test-keys" in n or n.startswith("tests/")]


def test_the_wheel_works_from_its_own_data(wheel, tmp_path):
    """Every module imports, and the data is the wheel's own."""
    modules, root, schemas = _probe(wheel, tmp_path, (
        "import importlib, pkgutil, identity_protocols\n"
        "from identity_protocols import resources\n"
        "names = [m.name for m in pkgutil.iter_modules(identity_protocols.__path__)]\n"
        "print(len([importlib.import_module(f'identity_protocols.{name}') for name in names]))\n"
        "print(resources.data_root())\n"
        "print(len(list(resources.schemas_dir().glob('*.schema.json'))))\n"
    ))
    assert int(modules) == len(list((REPO / "src" / "identity_protocols").glob("*.py"))) - 1  # not __init__
    assert Path(root) == tmp_path / "identity_protocols" / "_data"
    assert int(schemas) == len(list((REPO / "schemas").glob("*.schema.json")))


def test_the_wheel_declares_its_version_python_and_dependencies(wheel):
    assert wheel.name.startswith(f"identity_protocols-{identity_protocols.__version__}-")
    text = _metadata(wheel)
    assert "Requires-Python: >=3.11" in text
    for dependency in ("cryptography", "jsonschema", "referencing"):
        assert f"Requires-Dist: {dependency}" in text
