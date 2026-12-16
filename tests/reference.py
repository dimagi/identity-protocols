"""The harness's own cross-checks of the pure vectors' expectations.

These are deliberately small, written from 05 and 07 alone, and exist only so that a wrong
expectation in a vector fails here, before PR1b and PR1c build against it. They are not the
protocol library (PR1b), and nothing outside tests/ should import them. They read the published
numbers from constants/ and the header's stage codes from its schema, but their logic is their own.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from support import (
    b64u_decode, b64u_encode, is_valid, limits, model_constants, ref_validator, schemas, strict_loads,
)

LIMITS = limits()
MODEL_ROLES = tuple(model_constants()["model_roles"])
KMS_OAEP_SHA_256 = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
HEADER = "envelope-header.v1.schema.json"


def ok(**extra) -> dict:
    return {"ok": True, **extra}


def fail(code: str, **extra) -> dict:
    return {"ok": False, "code": code, **extra}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- IDs: the validation loop's steps 1-3 (05 §1.3)

_STEP1 = re.compile(r"[a-z]{1,8}-[0-9]{1,3}-[!-~]+\Z")
_UK1 = re.compile(
    r"(?P<uaid>[0-9a-hjkmnp-tv-z]{10})-"
    r"(?P<uuid>[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\Z"
)
KNOWN_ID_SCHEMES = {"uk-1"}


def passes_step1(id_: str) -> bool:
    return id_.isascii() and len(id_) <= 64 and bool(_STEP1.match(id_))


def step1_schema_agrees(id_: str) -> bool:
    return ref_validator("common.schema.json#/$defs/composite_id").is_valid(id_) == passes_step1(id_)


def parse_id(id_: str, id_schemes: list[str]) -> dict:
    if not passes_step1(id_):
        return fail("ID_MALFORMED", step=1)
    name, version, body = id_.split("-", 2)
    scheme = f"{name}-{version}"
    if scheme not in KNOWN_ID_SCHEMES or scheme not in id_schemes:
        return fail("ID_SCHEME_UNKNOWN", step=2)
    m = _UK1.match(body)
    if not m:
        return fail("ID_MALFORMED", step=3)
    return ok(scheme=scheme, slug=m["uuid"], parsed={"uaid": m["uaid"], "uuid": m["uuid"]})


# --- The envelope header (05 §2; 07 §3.3 steps 5, 6 and 10)


def header_stages() -> list[tuple[str, str, int]]:
    """(name, code, step) for each stage, in the order the header schema's allOf lists them."""
    schema = schemas()["envelope-header.v1"]
    out = []
    for entry in schema["allOf"]:
        name = entry["$ref"].removeprefix("#/$defs/")
        stage = schema["$defs"][name]
        out.append((name, stage["x-code"], stage["x-step"]))
    return out


def _first_failing_stage(header: dict, step: int) -> str | None:
    for name, code, stage_step in header_stages():
        if stage_step == step and not ref_validator(f"{HEADER}#/$defs/{name}").is_valid(header):
            return code
    return None


def parse_header(compact: str) -> dict:
    """07 §3.3 steps 5 and 6: size, compact form, strict JSON, then the step-6 stages in order."""
    if len(compact) > LIMITS["envelope_max_chars"]:
        return fail("ENVELOPE_TOO_LARGE")
    parts = compact.split(".")
    if len(parts) != 5:
        return fail("ENVELOPE_MALFORMED")
    try:
        raw = [b64u_decode(p) for p in parts]
        header = strict_loads(raw[0])
    except ValueError:
        return fail("ENVELOPE_MALFORMED")
    if not isinstance(header, dict):
        return fail("ENVELOPE_MALFORMED")
    code = _first_failing_stage(header, 6)
    return fail(code) if code else ok(header=header)


def check_context(header: dict) -> dict:
    """07 §3.3 step 10, on a header parse_header accepted."""
    code = _first_failing_stage(header, 10)
    return fail(code) if code else ok()


def open_envelope(compact: str, private_key_pkcs8: bytes) -> dict:
    parsed = parse_header(compact)
    if not parsed["ok"]:
        return parsed
    protected, ek, iv, ct, tag = compact.split(".")
    key = serialization.load_der_private_key(private_key_pkcs8, None)
    try:
        cek = key.decrypt(b64u_decode(ek), KMS_OAEP_SHA_256)
        iv_b, tag_b = b64u_decode(iv), b64u_decode(tag)
        if len(cek) != 32 or len(iv_b) != 12 or len(tag_b) != 16:
            return fail("DECRYPT_FAILED")
        plaintext = AESGCM(cek).decrypt(iv_b, b64u_decode(ct) + tag_b, protected.encode("ascii"))
    except (ValueError, InvalidTag):
        return fail("DECRYPT_FAILED")
    return ok(header=parsed["header"], plaintext=plaintext.decode("utf-8"))


def seal(protected: str, plaintext: str, cek: bytes, iv: bytes, encrypted_key: str) -> str:
    sealed = AESGCM(cek).encrypt(iv, plaintext.encode("utf-8"), protected.encode("ascii"))
    return ".".join((protected, encrypted_key, b64u_encode(iv), b64u_encode(sealed[:-16]), b64u_encode(sealed[-16:])))


# --- Sealed records (05 §3)


def check_record(type_: str, text: str, header_model_sha256: str | None, registered_embedding_dim: int | None) -> dict:
    try:
        record = strict_loads(text)
    except ValueError:
        return fail("RECORD_INVALID")
    if not is_valid(f"record-{type_}.v1", record):
        return fail("RECORD_INVALID")
    if type_ == "delete":
        return ok()
    model = record["model"]
    if model["model_sha256"] != header_model_sha256:
        return fail("RECORD_INVALID")
    dim = model["embedding_dim"]
    if registered_embedding_dim is not None and dim != registered_embedding_dim:
        return fail("RECORD_INVALID")
    for item in record["templates" if type_ == "enroll" else "samples"]:
        try:
            raw = b64u_decode(item["vector"])
        except ValueError:
            return fail("RECORD_INVALID")
        if len(raw) != 4 * dim:
            return fail("RECORD_INVALID")
        norm = math.sqrt(sum(v * v for v in struct.unpack(f"<{dim}f", raw)))
        if not abs(norm - 1) < LIMITS["norm_tolerance"]:  # written so that NaN fails
            return fail("RECORD_INVALID")
    return ok()


# --- Metadata (05 §4; 07 §3.3 step 12)


def is_canonical_metadata(data: bytes) -> bool:
    """05 §4's canonical text: printable ASCII bytes only (so no BOM, no other encoding, no control
    characters), no whitespace outside strings, no escapes but \\" and \\\\, and every number token at
    most metadata_number_max_chars long."""
    if any(b < 0x20 or b > 0x7E for b in data):
        return False
    text, i = data.decode("ascii"), 0
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                if text[i] == "\\":
                    if i + 1 >= len(text) or text[i + 1] not in '"\\':
                        return False
                    i += 1
                i += 1
        elif c == " ":
            return False
        elif c in "-0123456789":
            j = i
            while j < len(text) and text[j] in "-+.eE0123456789":
                j += 1
            if j - i > LIMITS["metadata_number_max_chars"]:
                return False
            i = j - 1
        i += 1
    return True


def check_metadata(type_: str, metadata_b64: str | None, header: dict) -> dict:
    if type_ == "delete":
        return ok() if metadata_b64 is None else fail("META_INVALID")
    if metadata_b64 is None:
        return fail("META_MISSING")
    data = b64u_decode(metadata_b64)
    if len(data) > LIMITS["metadata_max_bytes"]:
        return fail("META_TOO_LARGE")
    if not is_canonical_metadata(data):
        return fail("META_INVALID")
    digest = sha256_hex(data)
    if digest != header["meta_sha256"]:
        return fail("META_MISMATCH")
    try:
        doc = strict_loads(data)
    except ValueError:
        return fail("META_INVALID")
    if not is_valid(f"metadata-{type_}.v1", doc):
        return fail("META_INVALID")
    if doc["model_sha256"] != header["model_sha256"]:
        return fail("META_MISMATCH")
    return ok(meta_sha256=digest)


# --- model_sha256, bundles and register_model (05 §8)


def model_sha256(files: list[dict]) -> dict:
    roles = [f["role"] for f in files if f["role"] in MODEL_ROLES]
    if sorted(roles) != sorted(MODEL_ROLES):
        return fail("MANIFEST_INVALID")
    by_role = {f["role"]: f["sha256"] for f in files if f["role"] in MODEL_ROLES}
    text = "".join(f"{role} {by_role[role]}\n" for role in sorted(MODEL_ROLES))
    return ok(model_sha256=sha256_hex(text.encode("utf-8")), hashed_text=text)


def _is_number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def check_model_config(text: str) -> dict:
    """palm_model.json as the vault reads it (05 §8): strict JSON, a finite default_threshold within
    threshold_range, and a positive integer embedding_dim."""
    try:
        config = strict_loads(text.encode("utf-8"))
    except ValueError:
        return fail("MODEL_INVALID")
    low, high = LIMITS["threshold_range"]
    threshold, dim = (config.get(k) if isinstance(config, dict) else None for k in ("default_threshold", "embedding_dim"))
    # Compare before isfinite: a huge integer would overflow it.
    if not (_is_number(threshold) and low <= threshold <= high and math.isfinite(threshold)):
        return fail("MODEL_INVALID")
    if not (isinstance(dim, int) and not isinstance(dim, bool) and dim >= 1):
        return fail("MODEL_INVALID")
    return ok(default_threshold=threshold, embedding_dim=dim)


def register_model(args: dict) -> dict:
    """The vault's checks of register_model's args, which already passed their schema."""
    text = args["model_config"]
    config_hash = next(f["sha256"] for f in args["files"] if f["role"] == "model_config")
    try:
        if sha256_hex(text.encode("utf-8")) != config_hash:
            return fail("MODEL_INVALID")
    except UnicodeEncodeError:
        return fail("MODEL_INVALID")
    config = check_model_config(text)
    if not config["ok"]:
        return config
    if model_sha256(args["files"]).get("model_sha256") != args["model_sha256"]:
        return fail("MODEL_INVALID")
    return ok(model_sha256=args["model_sha256"], default_threshold=config["default_threshold"],
              embedding_dim=config["embedding_dim"])


def _version(v: str) -> list[int]:
    return [int(p) for p in v.split(".")]


def version_at_least(installed: str, minimum: str) -> bool:
    a, b = _version(installed), _version(minimum)
    width = max(len(a), len(b))
    return a + [0] * (width - len(a)) >= b + [0] * (width - len(b))


def verify_bundle(config_resource: dict, manifest_text: str, files: dict[str, str], installed: dict) -> dict:
    data = manifest_text.encode("utf-8")
    bundle_sha256 = sha256_hex(data)
    if bundle_sha256 != config_resource["sha256"]:
        return fail("BUNDLE_SHA256_MISMATCH")
    try:
        manifest = strict_loads(data)
    except ValueError:
        return fail("MANIFEST_INVALID")
    if not is_valid("manifest.v1", manifest):
        return fail("MANIFEST_INVALID")
    names = [f["name"] for f in manifest["files"]]
    if len(set(names)) != len(names):
        return fail("MANIFEST_INVALID")
    for f in manifest["files"]:
        if f["name"] not in files:
            return fail("FILE_MISSING")
        content = b64u_decode(files[f["name"]])
        if sha256_hex(content) != f["sha256"]:
            return fail("FILE_SHA256_MISMATCH")
        if len(content) != f["size"]:
            return fail("FILE_SIZE_MISMATCH")
    recomputed = model_sha256(manifest["files"])["model_sha256"]
    if not (recomputed == manifest["model_sha256"] == config_resource["model_sha256"]):
        return fail("MODEL_SHA256_MISMATCH")
    requires = manifest["requires"]
    if "identity_app_version_code" in installed and \
            installed["identity_app_version_code"] < requires["min_identity_app_version_code"]:
        return fail("REQUIRES_UNMET")
    if "mediapipe" in installed and not version_at_least(installed["mediapipe"], requires["mediapipe"]):
        return fail("REQUIRES_UNMET")
    return ok(bundle_sha256=bundle_sha256, model_sha256=recomputed)


# --- Queue messages: the schema, then the cross-field rules a schema can't state (07 §6.2-§6.4)


def check_message(direction: str, message: dict) -> dict:
    if not is_valid(f"{direction}.v1", message):
        return fail("MESSAGE_INVALID")
    kind = message["type"]
    if kind == "action":
        if sha256_hex(message["envelope"].encode("ascii")) != message["envelope_sha256"]:
            return fail("ENVELOPE_SHA256_MISMATCH")
        parsed = parse_header(message["envelope"])
        if parsed["ok"] and parsed["header"]["action_id"] != message["action_id"]:
            return fail("ACTION_ID_MISMATCH")
    elif kind == "action_result" and message["result"]["action_id"] != message["action_id"]:
        return fail("ACTION_ID_MISMATCH")
    elif kind == "transport_key_published" and message["kid"].split(":")[0] != message["vault_id"]:
        return fail("KID_VAULT_MISMATCH")
    return ok()
