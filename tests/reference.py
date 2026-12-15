"""The harness's own cross-checks of the pure vectors' expectations.

These are deliberately small, written from 05 and 07 alone, and exist only so that a wrong
expectation in a vector fails here, before PR1b and PR1c build against it. They are not the
protocol library (PR1b) and nothing should import them.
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

from support import BASE_URI, EcmaValidator, b64u_decode, b64u_encode, errors, is_valid, registry, strict_loads

MAX_ENVELOPE = 192 * 1024
MAX_METADATA = 1024 * 1024
MODEL_ROLES = ("embedding_weights", "landmarker", "model_config")
KMS_OAEP_SHA_256 = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def ok(**extra) -> dict:
    return {"ok": True, **extra}


def fail(code: str, **extra) -> dict:
    return {"ok": False, "code": code, **extra}


# --- IDs: the validation loop's steps 1-3 (05 §1.3)

_STEP1 = re.compile(r"[a-z]{1,8}-[0-9]{1,3}-[!-~]+\Z")
_UK1 = re.compile(
    r"(?P<uaid>[0-9a-hjkmnp-tv-z]{10})-"
    r"(?P<uuid>[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\Z"
)
REGISTRY = {"uk-1"}

_composite = EcmaValidator({"$ref": f"{BASE_URI}common.schema.json#/$defs/composite_id"}, registry=registry())


def passes_step1(id_: str) -> bool:
    return id_.isascii() and len(id_) <= 64 and bool(_STEP1.match(id_))


def step1_schema_agrees(id_: str) -> bool:
    return _composite.is_valid(id_) == passes_step1(id_)


def parse_id(id_: str, id_schemes: list[str]) -> dict:
    if not passes_step1(id_):
        return fail("ID_MALFORMED", step=1)
    name, version, body = id_.split("-", 2)
    scheme = f"{name}-{version}"
    if scheme not in REGISTRY or scheme not in id_schemes:
        return fail("ID_SCHEME_UNKNOWN", step=2)
    m = _UK1.match(body)
    if not m:
        return fail("ID_MALFORMED", step=3)
    return ok(scheme=scheme, slug=m["uuid"], parsed={"uaid": m["uaid"], "uuid": m["uuid"]})


# --- The envelope header (05 §2; 07 §3.3 steps 5, 6 and 10)

# Lower index wins. Structural faults first, then ver, type and attachments, then the per-type rules.
_PRECEDENCE = [
    "ENVELOPE_TOO_LARGE",
    "ENVELOPE_MALFORMED",
    "UNSUPPORTED_VERSION",
    "UNSUPPORTED_TYPE",
    "ATTACHMENTS_NOT_SUPPORTED",
    "ENVELOPE_MALFORMED/per-type",
    "CONTEXT_INVALID",
    "CONSENT_REF_INVALID",
]


def _header_error_code(err) -> str:
    path = list(err.absolute_path)
    per_type = "allOf" in err.absolute_schema_path
    if not path:
        return "ENVELOPE_MALFORMED/per-type" if per_type else "ENVELOPE_MALFORMED"
    head = path[0]
    if head == "ver":
        return "UNSUPPORTED_VERSION"
    if head == "type":
        return "UNSUPPORTED_TYPE"
    if head == "attachments":
        return "ATTACHMENTS_NOT_SUPPORTED" if err.validator == "maxItems" else "ENVELOPE_MALFORMED"
    if head in ("model_sha256", "meta_sha256"):
        return "ENVELOPE_MALFORMED/per-type"
    if head == "context":
        if len(path) == 1:
            if err.validator == "type":
                return "ENVELOPE_MALFORMED"
            if err.validator == "additionalProperties":
                return "ENVELOPE_MALFORMED/per-type"
            if err.validator == "required":
                missing = [p for p in err.validator_value if p not in err.instance]
                return "CONSENT_REF_INVALID" if missing == ["consent_ref"] else "CONTEXT_INVALID"
            if err.validator == "not":  # consent_ref present on a verify or delete
                return "CONSENT_REF_INVALID"
            raise AssertionError(f"unmapped context error: {err.validator} {err.message}")
        return "CONSENT_REF_INVALID" if path[1] == "consent_ref" else "CONTEXT_INVALID"
    return "ENVELOPE_MALFORMED"


def decode_header(compact: str):
    """(header, None) or (None, code) for the compact form and the protected header's JSON."""
    if len(compact) > MAX_ENVELOPE:
        return None, "ENVELOPE_TOO_LARGE"
    parts = compact.split(".")
    if len(parts) != 5:
        return None, "ENVELOPE_MALFORMED"
    try:
        raw = [b64u_decode(p) for p in parts]
        header = strict_loads(raw[0].decode("utf-8"))
    except ValueError:
        return None, "ENVELOPE_MALFORMED"
    if not isinstance(header, dict):
        return None, "ENVELOPE_MALFORMED"
    return header, None


def check_header(compact: str) -> dict:
    header, code = decode_header(compact)
    if code:
        return fail(code)
    found = {_header_error_code(e) for e in errors("envelope-header.v1", header)}
    if not found:
        return ok(header=header)
    worst = min(found, key=_PRECEDENCE.index)
    return fail(worst.split("/")[0])


def open_envelope(compact: str, private_key_pkcs8: bytes) -> dict:
    checked = check_header(compact)
    if not checked["ok"]:
        return checked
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
    return ok(header=checked["header"], plaintext=plaintext.decode("utf-8"))


def seal(protected: str, plaintext: str, cek: bytes, iv: bytes, encrypted_key: str) -> str:
    sealed = AESGCM(cek).encrypt(iv, plaintext.encode("utf-8"), protected.encode("ascii"))
    return ".".join((protected, encrypted_key, b64u_encode(iv), b64u_encode(sealed[:-16]), b64u_encode(sealed[-16:])))


# --- Sealed records (05 §3)


def check_record(type_: str, text: str, header_model_sha256: str | None) -> dict:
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
    for item in record["templates" if type_ == "enroll" else "samples"]:
        try:
            raw = b64u_decode(item["vector"])
        except ValueError:
            return fail("RECORD_INVALID")
        if len(raw) != 4 * dim:
            return fail("RECORD_INVALID")
        norm = math.sqrt(sum(v * v for v in struct.unpack(f"<{dim}f", raw)))
        if not abs(norm - 1) < 1e-3:  # written so that NaN fails
            return fail("RECORD_INVALID")
    return ok()


# --- Metadata (05 §4; 07 §3.3 step 12)


def check_metadata(type_: str, text: str | None, header: dict) -> dict:
    if type_ == "delete":
        return ok() if text is None else fail("META_INVALID")
    if text is None:
        return fail("META_MISSING")
    data = text.encode("utf-8")
    if len(data) > MAX_METADATA:
        return fail("META_TOO_LARGE")
    digest = hashlib.sha256(data).hexdigest()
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


# --- model_sha256 and bundles (05 §8)


def model_sha256(files: list[dict]) -> dict:
    roles = [f["role"] for f in files if f["role"] in MODEL_ROLES]
    if sorted(roles) != sorted(MODEL_ROLES):
        return fail("MANIFEST_INVALID")
    by_role = {f["role"]: f["sha256"] for f in files if f["role"] in MODEL_ROLES}
    text = "".join(f"{role} {by_role[role]}\n" for role in sorted(MODEL_ROLES))
    return ok(model_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(), hashed_text=text)


def _version(v: str) -> list[int]:
    return [int(p) for p in v.split(".")]


def version_at_least(installed: str, minimum: str) -> bool:
    a, b = _version(installed), _version(minimum)
    width = max(len(a), len(b))
    return a + [0] * (width - len(a)) >= b + [0] * (width - len(b))


def verify_bundle(config_resource: dict, manifest_text: str, files: dict[str, str], installed: dict) -> dict:
    data = manifest_text.encode("utf-8")
    bundle_sha256 = hashlib.sha256(data).hexdigest()
    if bundle_sha256 != config_resource["sha256"]:
        return fail("BUNDLE_SHA256_MISMATCH")
    try:
        manifest = strict_loads(data)
    except ValueError:
        return fail("MANIFEST_INVALID")
    names = [f.get("name") for f in manifest.get("files", [])] if isinstance(manifest, dict) else []
    if not is_valid("manifest.v1", manifest) or len(set(names)) != len(names):
        return fail("MANIFEST_INVALID")
    for f in manifest["files"]:
        if f["name"] not in files:
            return fail("FILE_MISSING")
        content = b64u_decode(files[f["name"]])
        if hashlib.sha256(content).hexdigest() != f["sha256"]:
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
