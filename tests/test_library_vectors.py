"""PR1b's done-check: the Python library passes every pure vector (05 §10)."""

from __future__ import annotations

import pytest

from identity_protocols import envelope, ids, messages, metadata, model, records, schemas
from identity_protocols.encoding import b64url_decode, sha256_hex
from identity_protocols.errors import IdError, ProtocolError
from support import pure_vectors, unwrap_with_test_key


def parse_id(i):
    parsed = ids.parse_id(i["id"], i["id_schemes"])
    return {"scheme": parsed.scheme, "slug": parsed.slug, "parsed": dict(parsed.fields)}


def parse_header(i):
    return {"header": envelope.parse_header(i["envelope"]).header}


def check_context(i):
    assert schemas.first_failing_stage(i["header"], schemas.PARSE_STEP) is None, \
        "check_context's input must pass parse_header's stages"
    envelope.check_context(i["header"])
    return {}


def open_(i):
    assert i["key"] == "test-transport"
    opened = envelope.open_envelope(i["envelope"], unwrap_with_test_key)
    return {"header": opened.header, "plaintext": opened.plaintext.decode("utf-8")}


def seal(i):
    plaintext = i["plaintext"].encode("utf-8")
    compact = envelope._seal_with(i["protected"], plaintext, cek=b64url_decode(i["cek"]), iv=b64url_decode(i["iv"]),
                                  encrypted_key=b64url_decode(i["encrypted_key"]))
    assert envelope.open_envelope(compact, unwrap_with_test_key).plaintext == plaintext
    return {"envelope": compact}


def check_record(i):
    records.check_record(i["type"], i["record"], i["header_model_sha256"], i["registered_embedding_dim"])
    return {}


def check_metadata(i):
    data = None if i["metadata"] is None else b64url_decode(i["metadata"])
    header = i["header"]
    metadata.check_metadata(i["type"], data, meta_sha256=header.get("meta_sha256"),
                            model_sha256=header.get("model_sha256"))
    return {} if data is None else {"meta_sha256": sha256_hex(data)}


def check_message(i):
    messages.check_message(i["direction"], i["message"])
    return {}


def parse_message(i):
    messages.parse_message(i["direction"], i["body"])
    return {}


def model_sha256(i):
    return {"model_sha256": model.model_sha256(i["files"]), "hashed_text": model.model_hashed_text(i["files"])}


def check_model_config(i):
    config = model.check_model_config(i["model_config"])
    return {"default_threshold": config.default_threshold, "embedding_dim": config.embedding_dim}


def verify_bundle(i):
    files = {name: b64url_decode(content) for name, content in i["files"].items()}
    verified = model.verify_bundle(i["config_resource"], i["manifest"].encode("utf-8"), files,
                                   model.Installed(**i["installed"]))
    return {"bundle_sha256": verified.bundle_sha256, "model_sha256": verified.model_sha256}


OPERATIONS = {
    "parse_id": parse_id, "parse_header": parse_header, "check_context": check_context, "open": open_,
    "seal": seal, "check_record": check_record, "check_metadata": check_metadata, "check_message": check_message,
    "parse_message": parse_message, "model_sha256": model_sha256, "check_model_config": check_model_config, "verify_bundle": verify_bundle,
}
VECTORS = pure_vectors()


def run(vector) -> dict:
    inputs = vector["inputs"]
    if inputs["operation"] == "validate":
        return {"ok": schemas.is_valid(inputs["schema"], inputs["document"])}
    try:
        return {"ok": True, **OPERATIONS[inputs["operation"]](inputs)}
    except IdError as e:
        return {"ok": False, "code": e.code, "step": e.step}
    except ProtocolError as e:
        return {"ok": False, "code": e.code}


def test_every_operation_is_run():
    operations = set(schemas.schema("vector")["$defs"]["operation"]["enum"])
    assert operations == set(OPERATIONS) | {"validate"}
    assert {v["inputs"]["operation"] for v in VECTORS} == operations


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_pure_vector(vector):
    expected, got = vector["expect"]["library"], run(vector)
    if expected["ok"]:
        assert {k: got.get(k) for k in expected} == expected  # a vector may list fewer outputs
    else:
        assert got == expected
