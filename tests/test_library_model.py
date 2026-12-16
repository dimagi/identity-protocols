"""Models: model_sha256, bundle verification, palm_model.json's rules and register_model's checks."""

from __future__ import annotations

import pytest

from identity_protocols.encoding import b64url_decode, sha256_hex
from identity_protocols.errors import ProtocolError
from identity_protocols.model import (
    Installed, check_model_config, check_register_model, model_hashed_text, model_sha256, verify_bundle,
)
from support import pure_vectors, scenario_vectors

BUNDLE = next(v["inputs"] for v in pure_vectors("verify_bundle") if v["id"] == "manifest-bundle-valid")
FILES = {name: b64url_decode(content) for name, content in BUNDLE["files"].items()}


def test_model_sha256_is_the_hash_of_its_hashed_text():
    files = [{"role": role, "sha256": sha256_hex(role.encode())} for role in
             ("model_config", "landmarker", "embedding_weights", "readme")]
    text = model_hashed_text(files)
    assert text.splitlines() == [f"{role} {sha256_hex(role.encode())}" for role in
                                 ("embedding_weights", "landmarker", "model_config")], "sorted, model roles only"
    assert model_sha256(files) == sha256_hex(text.encode("utf-8"))


def test_verify_bundle_returns_its_hashes_and_manifest():
    verified = verify_bundle(BUNDLE["config_resource"], BUNDLE["manifest"].encode(), FILES, Installed())
    assert verified.bundle_sha256 == BUNDLE["config_resource"]["sha256"]
    assert verified.model_sha256 == verified.manifest["model_sha256"] == BUNDLE["config_resource"]["model_sha256"]
    assert "provenance" not in repr(verified)


@pytest.mark.parametrize("installed,met", [
    (Installed(), True),
    (Installed(identity_app_version_code=3, mediapipe="1.1.1"), True),
    (Installed(mediapipe="1.1"), False),
    (Installed(mediapipe="1.1.1.0"), True),
    (Installed(identity_app_version_code=2), False),
])
def test_requires_checks_only_what_is_installed(installed, met):
    try:
        verify_bundle(BUNDLE["config_resource"], BUNDLE["manifest"].encode(), FILES, installed)
    except ProtocolError as e:
        assert not met and e.code == "REQUIRES_UNMET"
    else:
        assert met


def test_installed_takes_only_what_it_names():
    """A misspelt key would otherwise go unchecked."""
    with pytest.raises(TypeError):
        Installed(identity_app_version=3)


def test_a_deep_manifest_is_manifest_invalid():
    manifest = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(ProtocolError) as raised:
        verify_bundle({"sha256": sha256_hex(manifest), "model_sha256": "0" * 64}, manifest, {}, Installed())
    assert raised.value.code == "MANIFEST_INVALID"


@pytest.mark.parametrize("text", [
    '{"default_threshold": 0.5, "embedding_dim": 0}',
    '{"default_threshold": 0.5, "embedding_dim": 512.0}',
    '{"default_threshold": true, "embedding_dim": 512}',
    '{"default_threshold": -1.01, "embedding_dim": 512}',
    '{"default_threshold": ' + "9" * 400 + ', "embedding_dim": 512}',
    '{"default_threshold": 0.5, "embedding_dim": 512, "x": "\\ud800"}',
    '[' * 100_000 + ']' * 100_000,
    '[0.5]',
])
def test_model_config_refusals(text):
    with pytest.raises(ProtocolError) as raised:
        check_model_config(text)
    assert raised.value.code == "MODEL_INVALID"


@pytest.mark.parametrize("threshold", ["-1", "1", "0", "0.3884"])
def test_model_config_accepts_the_range_inclusive(threshold):
    assert check_model_config(f'{{"default_threshold": {threshold}, "embedding_dim": 512}}').embedding_dim == 512


def _register_model_cases():
    """Each register_model a scenario delivers whose wrapper is valid, with the command_result the vault
    must give."""
    cases = []
    for v in scenario_vectors():
        results = {m["command_id"]: m for s in v["expect"].get("vault", {}).get("steps", []) for m in s["outbox"]
                   if m["type"] == "command_result"}
        for s in v["steps"]:
            message = s.get("deliver", {})
            if message.get("type") == "command" and message["command"] == "register_model":
                cases.append(pytest.param(message["args"], results[message["command_id"]],
                                          id=f"{v['id']}/{message['command_id'][:8]}"))
    return cases


@pytest.mark.parametrize("args,expected", _register_model_cases())
def test_register_model_agrees_with_the_scenarios(args, expected):
    try:
        model = check_register_model(args)
    except ProtocolError as e:
        assert (expected["status"], expected["code"]) == ("rejected", e.code)
    else:
        assert expected["status"] == "ok"
        assert expected["result"] == {"model_sha256": model.model_sha256, "default_threshold": model.default_threshold}
        assert model.model_config == args["model_config"] and model.embedding_dim == 512
        assert args["model_config"] not in repr(model)


def test_register_model_refuses_bad_args():
    with pytest.raises(ProtocolError) as raised:
        check_register_model({"vault_id": "vlt_x"})
    assert raised.value.code == "ARGS_INVALID"


def test_register_model_refuses_a_config_with_a_lone_surrogate():
    """Its text has no UTF-8 bytes to hash: MODEL_INVALID, not a UnicodeEncodeError."""
    args = next(case.values[0] for case in _register_model_cases() if case.values[1]["status"] == "ok")
    with pytest.raises(ProtocolError) as raised:
        check_register_model(dict(args, model_config=args["model_config"][:-1] + "\ud800}"))
    assert raised.value.code == "MODEL_INVALID"
