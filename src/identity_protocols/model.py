"""A model's identity, bundle verification and register_model's checks (05 §8).

Models are data: real model files are uploaded, never committed (D50). This module only hashes and
checks them.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from .encoding import is_json_integer, is_json_number, loads, sha256_hex
from .errors import Code, ProtocolError
from .resources import constant, limits, model_roles
from .schemas import is_valid


def model_hashed_text(files: Iterable[Mapping]) -> str:
    """The text whose SHA-256 is model_sha256: one line '<role> <sha256>\\n' per model role, sorted by role.
    Files under other roles don't count.

    Raises ``ProtocolError(MANIFEST_INVALID)`` unless each model role appears exactly once."""
    roles = model_roles()
    by_role: dict[str, str] = {}
    for f in files:
        if f["role"] in roles:
            if f["role"] in by_role:
                raise ProtocolError(Code.MANIFEST_INVALID)
            by_role[f["role"]] = f["sha256"]
    if set(by_role) != set(roles):
        raise ProtocolError(Code.MANIFEST_INVALID)
    line = constant("model")["hashed_line"]
    return "".join(line.format(role=role, sha256=by_role[role]) for role in sorted(roles))


def model_sha256(files: Iterable[Mapping]) -> str:
    """A model's identity (05 §8): the SHA-256 of ``model_hashed_text(files)``.

    Raises ``ProtocolError(MANIFEST_INVALID)`` unless each model role appears exactly once."""
    return sha256_hex(model_hashed_text(files).encode("utf-8"))


@dataclass(frozen=True)
class Installed:
    """What the caller can check of a bundle's ``requires``: CommCare knows the identity app's
    versionCode, and the identity app knows its MediaPipe (06 §6 step 5). Leave out what you don't check."""

    identity_app_version_code: int | None = None
    mediapipe: str | None = None


@dataclass(frozen=True)
class VerifiedBundle:
    bundle_sha256: str
    model_sha256: str
    manifest: dict = field(repr=False)


def _version_parts(version: str) -> list[int]:
    return [int(part) for part in version.split(".")]


def _version_at_least(installed: str, minimum: str) -> bool:
    """Dotted numeric versions, part by part, a missing part counting as 0 (05 §8)."""
    have, need = _version_parts(installed), _version_parts(minimum)
    width = max(len(have), len(need))
    return have + [0] * (width - len(have)) >= need + [0] * (width - len(need))


def verify_bundle(config_resource: Mapping, manifest: bytes, files: Mapping[str, bytes],
                  installed: Installed) -> VerifiedBundle:
    """Verify a downloaded bundle (05 §8; 06 §6), in order:

    - the manifest's bytes hash to the config's ``resources[].sha256`` (BUNDLE_SHA256_MISMATCH);
    - the manifest is strict JSON, valid against manifest.v1, with unique file names (MANIFEST_INVALID);
    - each file is present, with the manifest's hash and size (FILE_MISSING, FILE_SHA256_MISMATCH,
      FILE_SIZE_MISMATCH);
    - model_sha256 recomputes and equals the manifest's and the config's (MODEL_SHA256_MISMATCH);
    - ``requires`` is met by what ``installed`` gives (REQUIRES_UNMET).

    Raises ``ProtocolError`` with one of those codes."""
    bundle_sha256 = sha256_hex(manifest)
    if bundle_sha256 != config_resource["sha256"]:
        raise ProtocolError(Code.BUNDLE_SHA256_MISMATCH)
    try:
        document = loads(manifest)
    except ValueError:
        raise ProtocolError(Code.MANIFEST_INVALID) from None
    if not is_valid("manifest.v1", document):
        raise ProtocolError(Code.MANIFEST_INVALID)
    names = [f["name"] for f in document["files"]]
    if len(set(names)) != len(names):
        raise ProtocolError(Code.MANIFEST_INVALID)
    for f in document["files"]:
        if f["name"] not in files:
            raise ProtocolError(Code.FILE_MISSING)
        content = files[f["name"]]
        if sha256_hex(content) != f["sha256"]:
            raise ProtocolError(Code.FILE_SHA256_MISMATCH)
        if len(content) != f["size"]:
            raise ProtocolError(Code.FILE_SIZE_MISMATCH)
    recomputed = model_sha256(document["files"])
    if not recomputed == document["model_sha256"] == config_resource["model_sha256"]:
        raise ProtocolError(Code.MODEL_SHA256_MISMATCH)
    requires = document["requires"]
    if installed.identity_app_version_code is not None and \
            installed.identity_app_version_code < requires["min_identity_app_version_code"]:
        raise ProtocolError(Code.REQUIRES_UNMET)
    if installed.mediapipe is not None and not _version_at_least(installed.mediapipe, requires["mediapipe"]):
        raise ProtocolError(Code.REQUIRES_UNMET)
    return VerifiedBundle(bundle_sha256, recomputed, document)


@dataclass(frozen=True)
class ModelConfig:
    default_threshold: float
    embedding_dim: int


def check_model_config(text: str) -> ModelConfig:
    """Read palm_model.json the way the vault must (05 §8): strict JSON (no NaN or Infinity, no duplicate
    key, so a reviewer and a parser read the same default), a finite ``default_threshold`` within
    limits.json's threshold_range, and a positive integer ``embedding_dim``.

    Raises ``ProtocolError(MODEL_INVALID)``."""
    try:
        config = loads(text.encode("utf-8"))
    except ValueError:  # UnicodeEncodeError, for a lone surrogate in the text, is one too
        raise ProtocolError(Code.MODEL_INVALID) from None
    if not isinstance(config, dict):
        raise ProtocolError(Code.MODEL_INVALID)
    threshold, dim = config.get("default_threshold"), config.get("embedding_dim")
    low, high = limits()["threshold_range"]
    # The range comes before isfinite, which overflows on a huge integer.
    if not (is_json_number(threshold) and low <= threshold <= high and math.isfinite(threshold)):
        raise ProtocolError(Code.MODEL_INVALID)
    if not (is_json_integer(dim) and dim >= 1):
        raise ProtocolError(Code.MODEL_INVALID)
    return ModelConfig(threshold, dim)


@dataclass(frozen=True)
class RegisteredModel:
    model_sha256: str
    default_threshold: float
    embedding_dim: int
    model_config: str = field(repr=False)


def check_register_model(args: Mapping) -> RegisteredModel:
    """The vault's checks of a register_model command's args (05 §8; 07 §6.2): that they're valid
    (ARGS_INVALID); that ``model_config``'s UTF-8 bytes hash to the model_config role's sha256; that the
    config is sound (``check_model_config``); and that model_sha256 recomputes from the three role hashes
    (each MODEL_INVALID). The vault stores what this returns. It never receives weights.

    Raises ``ProtocolError``: ARGS_INVALID or MODEL_INVALID."""
    if not is_valid("inbox-command.v1", args, definition="args_register_model"):
        raise ProtocolError(Code.ARGS_INVALID)
    text = args["model_config"]
    config_hash = next(f["sha256"] for f in args["files"] if f["role"] == "model_config")
    try:
        text_hash = sha256_hex(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ProtocolError(Code.MODEL_INVALID) from None
    if text_hash != config_hash:
        raise ProtocolError(Code.MODEL_INVALID)
    config = check_model_config(text)
    recomputed = model_sha256(args["files"])
    if recomputed != args["model_sha256"]:
        raise ProtocolError(Code.MODEL_INVALID)
    return RegisteredModel(recomputed, config.default_threshold, config.embedding_dim, text)
