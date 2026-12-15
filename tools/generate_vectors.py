#!/usr/bin/env python3
"""Generate the identity-protocols test vectors (05 §10) into vectors/.

Everything is synthetic: the key pair, the model bundles, every template and sample. Two kinds of
value can't be recomputed, so they are frozen in tools/frozen.json:
  - the test-only RSA-3072 key pair;
  - each envelope's encrypted content key, since RSA-OAEP is randomised.
Given those, this script is deterministic. Every CEK, IV, UUID, case ID and vector value is
derived from a label, so the envelopes, and the envelope_sha256 values in the replay vectors, never
churn.

  uv run python tools/generate_vectors.py           # rewrite vectors/; fails if a frozen value is missing
  uv run python tools/generate_vectors.py --check   # exit 1 if vectors/ differs from what would be written
  uv run python tools/generate_vectors.py --freeze  # add missing frozen values, drop unused ones, then write
"""

from __future__ import annotations

import argparse
import base64
import copy
import dataclasses
import hashlib
import json
import math
import pathlib
import struct
import sys
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO = pathlib.Path(__file__).resolve().parents[1]
VECTORS = REPO / "vectors"
FROZEN_PATH = REPO / "tools" / "frozen.json"
STRATEGIES = json.loads((REPO / "constants" / "strategies.json").read_text("utf-8"))["builtin"]
ENROL = STRATEGIES["palm"]["enroll"]
VERIFY = STRATEGIES["palm"]["verify"]

MAX_ENVELOPE = 192 * 1024  # 05 §2
MAX_METADATA = 1024 * 1024  # 05 §4
TEST_KEY = "test-transport"
DIM = 512
MODEL_ROLES = ("embedding_weights", "landmarker", "model_config")
OAEP = {
    "RSA-OAEP-256": padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    # The JVM/Android default for "OAEPWithSHA-256AndMGF1Padding" (SP1 finding 1). KMS can't unwrap it.
    "RSA-OAEP-256-MGF1-SHA1": padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None),
}


# --------------------------------------------------------------------------------------------
# Encoding helpers


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def compact_json(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True)


def derive(purpose: str, label: str, n: int) -> bytes:
    """n deterministic bytes for one labelled purpose."""
    out, counter = b"", 0
    while len(out) < n:
        out += hashlib.sha256(f"identity-protocols PR1a|{purpose}|{label}|{counter}".encode()).digest()
        counter += 1
    return out[:n]


def uuid4_of(label: str) -> str:
    b = bytearray(derive("uuid", label, 16))
    b[6] = 0x40 | (b[6] & 0x0F)
    b[8] = 0x80 | (b[8] & 0x3F)
    return str(uuid.UUID(bytes=bytes(b)))


CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"


def synthetic_id(prefix: str, tag: str) -> str:
    body = (tag + "0" * 26)[:26]
    assert all(c in CROCKFORD for c in body), body
    return prefix + body


def uk1(uaid: str, label: str) -> str:
    return f"uk-1-{uaid}-{uuid4_of(label)}"


T0 = datetime(2027, 1, 15, 9, 0, tzinfo=timezone.utc)


def ts(**delta) -> str:
    t = T0 + timedelta(**delta)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


CLOCK = ts()

# --------------------------------------------------------------------------------------------
# Synthetic parties

APP_A = synthetic_id("app_", "test0app0a")
APP_B = synthetic_id("app_", "test0app0b")
VAULT_A = synthetic_id("vlt_", "test0vt0a")
VAULT_B = synthetic_id("vlt_", "test0vt0b")
RES_A = synthetic_id("res_", "test0res0a")
KID_A = f"{VAULT_A}:t1"
KID_A2 = f"{VAULT_A}:t2"
UAID_A = "k3f9q2abcd"  # 05 §1.2's example
UAID_B = "m7wx4trs2e"
WORKERS = {"worker-a": UAID_A, "worker-b": UAID_B}
CONSENT = "palm-consent-v1"


# --------------------------------------------------------------------------------------------
# Frozen values


class Frozen:
    def __init__(self, freeze: bool):
        self.freeze = freeze
        self.data = json.loads(FROZEN_PATH.read_text("utf-8")) if FROZEN_PATH.exists() else {}
        self.data.setdefault("encrypted_keys", {})
        self.used: set[str] = set()
        self._key = None

    @property
    def private_key(self) -> rsa.RSAPrivateKey:
        if self._key is None:
            if "test_key" not in self.data:
                if not self.freeze:
                    sys.exit("tools/frozen.json has no test key; run with --freeze")
                key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
                der = key.private_bytes(
                    serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                )
                self.data["test_key"] = {"private_key_pkcs8": b64u(der)}
            self._key = serialization.load_der_private_key(b64d(self.data["test_key"]["private_key_pkcs8"]), None)
        return self._key

    @property
    def public_spki(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def encrypted_key(self, label: str, cek: bytes, alg: str) -> bytes:
        if label in self.used:
            raise ValueError(f"envelope label {label!r} used twice; each envelope needs its own CEK")
        self.used.add(label)
        entry = self.data["encrypted_keys"].get(label)
        if entry is not None and entry["alg"] == alg and entry["cek_sha256"] == sha256_hex(cek):
            return b64d(entry["encrypted_key"])
        if not self.freeze:
            sys.exit(f"no frozen encrypted key matches envelope {label!r}; run with --freeze")
        ek = self.private_key.public_key().encrypt(cek, OAEP[alg])
        self.data["encrypted_keys"][label] = {"alg": alg, "cek_sha256": sha256_hex(cek), "encrypted_key": b64u(ek)}
        return ek

    def save(self) -> None:
        keys = self.data["encrypted_keys"]
        self.data = {
            "warning": "TEST ONLY. The generator's frozen inputs: the test transport key pair (also published in "
                       "vectors/test-keys.json) and each envelope's encrypted content key. They protect nothing.",
            "test_key": self.data["test_key"],
            "encrypted_keys": {k: keys[k] for k in sorted(keys) if k in self.used},
        }
        FROZEN_PATH.write_text(json.dumps(self.data, indent=2) + "\n", "utf-8")


FROZEN: Frozen  # set in main()


# --------------------------------------------------------------------------------------------
# Synthetic model bundles (models are data, never committed: D50)


def model_sha256_of(role_hashes: dict[str, str]) -> tuple[str, str]:
    text = "".join(f"{role} {role_hashes[role]}\n" for role in sorted(MODEL_ROLES))
    return sha256_hex(text.encode("utf-8")), text


def palm_model_config(threshold: float, tag: str) -> str:
    doc = {
        "synthetic": True,
        "note": "Synthetic model config for identity-protocols test vectors. Not a real model.",
        "name": f"synthetic-{tag}",
        "embedding_dim": DIM,
        "default_threshold": threshold,
        "thresholds": [
            {"far": 0.01, "threshold": round(threshold - 0.1, 4)},
            {"far": 0.001, "threshold": threshold},
            {"far": 0.0001, "threshold": round(threshold + 0.1, 4)},
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


@dataclasses.dataclass
class Bundle:
    version: str
    threshold: float
    name: str = "synthetic-test-bundle"

    def __post_init__(self):
        weights = b"IDENTITY-PROTOCOLS SYNTHETIC TEST WEIGHTS. NOT A MODEL.\n" * 8
        landmarker = b"IDENTITY-PROTOCOLS SYNTHETIC TEST LANDMARKER. NOT A MODEL.\n" * 4
        self.model_config = palm_model_config(self.threshold, self.version)
        self.files = [
            ("synthetic_weights.bin", "embedding_weights", weights),
            ("synthetic_landmarker.task", "landmarker", landmarker),
            ("palm_model.json", "model_config", self.model_config.encode("utf-8")),
        ]
        self.role_hashes = {role: sha256_hex(data) for _, role, data in self.files}
        self.model_sha256, self.hashed_text = model_sha256_of(self.role_hashes)
        self.requires = {"mediapipe": "1.1.1", "min_identity_app_version_code": 3}

    def manifest(self, **overrides) -> dict:
        m = {
            "ver": 1,
            "bundle": {"name": self.name, "version": self.version},
            "model_sha256": self.model_sha256,
            "files": [
                {"name": name, "role": role, "sha256": sha256_hex(data), "size": len(data)}
                for name, role, data in self.files
            ],
            "requires": dict(self.requires),
            "model": {"family": "synthetic", "embedding_dim": DIM, "input": "synthetic"},
            "provenance": {"source_run": "synthetic", "created_at": "2026-12-15T00:00:00.000Z", "licence": "test data only"},
        }
        m.update(overrides)
        return m

    @staticmethod
    def text(manifest: dict) -> str:
        return json.dumps(manifest, indent=2) + "\n"

    @property
    def manifest_text(self) -> str:
        return self.text(self.manifest())

    @property
    def bundle_sha256(self) -> str:
        return sha256_hex(self.manifest_text.encode("utf-8"))

    @property
    def size(self) -> int:
        return sum(len(data) for _, _, data in self.files)

    def file_contents(self) -> dict[str, str]:
        return {name: b64u(data) for name, _, data in self.files}

    def registered(self) -> dict:
        return {"model_sha256": self.model_sha256, "default_threshold": self.threshold, "model_config": self.model_config}

    def register_args(self, **overrides) -> dict:
        args = {
            "vault_id": VAULT_A,
            "model_sha256": self.model_sha256,
            "files": [{"role": role, "sha256": self.role_hashes[role]} for role in MODEL_ROLES],
            "model_config": self.model_config,
        }
        args.update(overrides)
        return args


M1 = Bundle("test-1", 0.5)
M2 = Bundle("test-2", 0.6)


# --------------------------------------------------------------------------------------------
# Records, metadata, headers, envelopes

POSES = [(0, 1.0), (90, 1.0), (180, 1.0), (270, 1.0), (0, 0.75)]  # palm's AUTO_ENROLL_POSES


def embedding(label: str, *, dim: int = DIM, norm: float = 1.0, nan: bool = False) -> str:
    raw = derive("embedding", label, dim * 4)
    values = [int.from_bytes(raw[4 * i : 4 * i + 4], "little") / 2**32 - 0.5 for i in range(dim)]
    scale = norm / math.sqrt(sum(v * v for v in values))
    values = [v * scale for v in values]
    if nan:
        values[0] = float("nan")
    return b64u(struct.pack(f"<{dim}f", *values))


def model_block(model_sha256: str) -> dict:
    return {"model_sha256": model_sha256, "embedding_dim": DIM, "encoding": "f32le"}


def enroll_record(label: str, *, hand="left", strategy=ENROL, model_sha256=M1.model_sha256, n=5) -> dict:
    templates = []
    for i in range(n):
        rotation, scale = POSES[i % len(POSES)]
        templates.append({"pose": {"rotation": rotation, "scale": scale}, "vector": embedding(f"{label}/t{i}")})
    return {
        "ver": 1, "modality": "palm", "hand": hand, "strategy": strategy,
        "model": model_block(model_sha256), "templates": templates,
    }


def verify_record(label: str, *, hands=("left", "left"), strategy=VERIFY, model_sha256=M1.model_sha256) -> dict:
    samples = [{"hand": hand, "vector": embedding(f"{label}/s{i}")} for i, hand in enumerate(hands)]
    return {"ver": 1, "modality": "palm", "strategy": strategy, "model": model_block(model_sha256), "samples": samples}


def delete_record(reason="consent_withdrawn", note=None) -> dict:
    record = {"ver": 1, "reason": reason}
    if note is not None:
        record["note"] = note
    return record


DEVICE = {"manufacturer": "SyntheticCo", "model": "Test Device 1", "sdk_int": 30, "abi": "arm64-v8a"}


def capture(hand: str, i: int, pose) -> dict:
    return {
        "hand": hand,
        "attempts": 1 + i % 3,
        "capture_ms": 2100 + 173 * i,
        "engaged_ms": 1600 + 97 * i,
        "torch": False,
        "outline_rotation": pose["rotation"] if pose else None,
        "outline_scale": pose["scale"] if pose else None,
        "handedness": hand.capitalize(),
        "handedness_score": round(0.97 - 0.01 * i, 2),
    }


def metadata_doc(type_: str, record: dict) -> dict:
    doc = {
        "ver": 1, "commcare_version": "2.66.0", "identity_app_version": "0.1.0-test", "device": dict(DEVICE),
        "model_sha256": record["model"]["model_sha256"], "strategy": record["strategy"],
    }
    if type_ == "enroll":
        doc["hands"] = [record["hand"]]
        doc["captures"] = [capture(record["hand"], i, t["pose"]) for i, t in enumerate(record["templates"])]
        doc["self_consistency"] = 0.81
    else:
        doc["hands"] = list(dict.fromkeys(s["hand"] for s in record["samples"]))
        doc["captures"] = [capture(s["hand"], i, None) for i, s in enumerate(record["samples"])]
    return doc


def make_header(type_, *, action_id, vault_key, app=APP_A, kid=KID_A, form_instance_id, case_id, created_at,
                consent_ref=None, model_sha256=None, meta_sha256=None) -> dict:
    context = {"form_instance_id": form_instance_id, "case_id": case_id, "created_at": created_at}
    if consent_ref is not None:
        context["consent_ref"] = consent_ref
    header = {
        "alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": kid, "typ": "identity-action", "cty": "application/json",
        "ver": 1, "type": type_, "action_id": action_id, "application_id": app, "vault_key": vault_key,
        "context": context,
    }
    if model_sha256 is not None:
        header["model_sha256"] = model_sha256
    if meta_sha256 is not None:
        header["meta_sha256"] = meta_sha256
    header["attachments"] = []
    return header


@dataclasses.dataclass
class Envelope:
    compact: str
    protected: str
    cek: bytes
    iv: bytes
    encrypted_key: bytes
    plaintext: bytes

    @property
    def sha256(self) -> str:
        return sha256_hex(self.compact.encode("ascii"))

    @property
    def header(self) -> dict:
        return json.loads(b64d(self.protected))


def assemble(protected: str, ek: bytes, iv: bytes, ct: bytes, tag: bytes) -> str:
    return ".".join((protected, b64u(ek), b64u(iv), b64u(ct), b64u(tag)))


def seal(label: str, header: dict | str, plaintext: bytes, *, alg: str = "RSA-OAEP-256") -> Envelope:
    """JWE compact serialization, RSA-OAEP-256 + A256GCM; AAD is the protected header's base64url ASCII."""
    header_text = header if isinstance(header, str) else compact_json(header)
    protected = b64u(header_text.encode("utf-8"))
    cek, iv = derive("cek", label, 32), derive("iv", label, 12)
    ek = FROZEN.encrypted_key(label, cek, alg)
    sealed = AESGCM(cek).encrypt(iv, plaintext, protected.encode("ascii"))
    compact = assemble(protected, ek, iv, sealed[:-16], sealed[-16:])
    return Envelope(compact, protected, cek, iv, ek, plaintext)


def parts(env: Envelope) -> list[str]:
    return env.compact.split(".")


@dataclasses.dataclass
class Action:
    label: str
    type: str
    uaid: str
    action_id: str
    vault_key: str
    case_id: str
    header: dict
    record: dict
    metadata_text: str | None
    envelope: Envelope

    def request(self) -> dict:
        request = {"envelope": self.envelope.compact}
        if self.metadata_text is not None:
            request["metadata"] = b64u(self.metadata_text.encode("utf-8"))
        return request

    def inbox(self, received_at: str, submitter_uaid: str | None = None) -> dict:
        return {
            "ver": 1, "type": "action", "action_id": self.action_id,
            "submitter_uaid": submitter_uaid or self.uaid, "received_at": received_at,
            "envelope_sha256": self.envelope.sha256, "envelope": self.envelope.compact,
        }


def make_action(label, type_, *, uaid=UAID_A, action_id=None, vault_key=None, case_id=None, app=APP_A,
                kid=KID_A, created_at=None, consent_ref=CONSENT, record=None, edit_header=None,
                metadata_text=None) -> Action:
    action_id = action_id or uk1(uaid, f"{label}/action")
    vault_key = vault_key or uk1(uaid, f"{label}/vault-key")
    case_id = case_id or uuid4_of(f"{label}/case")
    if record is None:
        record = {"enroll": enroll_record, "verify": verify_record}.get(type_, lambda _: delete_record())(label)
    model_sha256 = meta_sha256 = None
    if type_ in ("enroll", "verify"):
        if metadata_text is None:
            metadata_text = compact_json(metadata_doc(type_, record))
        model_sha256 = record["model"]["model_sha256"]
        meta_sha256 = sha256_hex(metadata_text.encode("utf-8"))
    header = make_header(
        type_, action_id=action_id, vault_key=vault_key, app=app, kid=kid,
        form_instance_id=uuid4_of(f"{label}/form"), case_id=case_id, created_at=created_at or ts(minutes=-5),
        consent_ref=consent_ref if type_ == "enroll" else None, model_sha256=model_sha256, meta_sha256=meta_sha256,
    )
    if edit_header:
        edit_header(header)
    envelope = seal(label, header, compact_json(record).encode("utf-8"))
    return Action(label, type_, uaid, action_id, vault_key, case_id, header, record, metadata_text, envelope)


# --------------------------------------------------------------------------------------------
# Vector collection

OUT: list[dict] = []


def pure(id_: str, group: str, description: str, inputs: dict, library: dict) -> None:
    OUT.append({"id": id_, "kind": "pure", "group": group, "description": description, "inputs": inputs,
                "expect": {"library": library}})


def scenario(id_: str, group: str, description: str, inputs: dict, steps: list, expect: dict) -> None:
    OUT.append({"id": id_, "kind": "scenario", "group": group, "description": description, "inputs": inputs,
                "clock": CLOCK, "steps": steps, "expect": expect})


def fail(code: str, **extra) -> dict:
    return {"ok": False, "code": code, **extra}


# --------------------------------------------------------------------------------------------
# pure: IDs (05 §1.2-§1.3 steps 1-3)

VALID_ID = "uk-1-k3f9q2abcd-1b4e28ba-2fa1-41d2-883f-0016d3cca427"  # 05 §1.2's example


def ids() -> None:
    def vec(name, description, id_, expect, schemes=("uk-1",)):
        pure(f"ids-{name}", "ids", description, {"operation": "parse_id", "id": id_, "id_schemes": list(schemes)}, expect)

    def ok(id_):
        uaid, slug = id_[5:15], id_[16:]
        return {"ok": True, "scheme": "uk-1", "slug": slug, "parsed": {"uaid": uaid, "uuid": slug}}

    vec("uk1-valid", "05 §1.2's example: a valid uk-1 ID. The slug is the UUID.", VALID_ID, ok(VALID_ID))
    variant_b = VALID_ID.replace("-883f-", "-b83f-")
    vec("uk1-valid-variant-b", "A valid uk-1 ID whose UUID has variant nibble b.", variant_b, ok(variant_b))
    vec("uuid-uppercase", "Uppercase UUID hex: uk-1's body is lowercase only (step 3).",
        "uk-1-k3f9q2abcd-1B4E28BA-2FA1-41D2-883F-0016D3CCA427", fail("ID_MALFORMED", step=3))
    vec("uaid-uppercase", "Uppercase uaid: Crockford base32 here is lowercase only (step 3).",
        "uk-1-K3F9Q2ABCD-1b4e28ba-2fa1-41d2-883f-0016d3cca427", fail("ID_MALFORMED", step=3))
    vec("scheme-uppercase", "Uppercase scheme name: no scheme token, so step 1 fails.",
        "UK-1-k3f9q2abcd-1b4e28ba-2fa1-41d2-883f-0016d3cca427", fail("ID_MALFORMED", step=1))
    vec("uuid-version-1", "The UUID's version nibble is 1, not 4 (step 3).",
        VALID_ID.replace("-41d2-", "-11d2-"), fail("ID_MALFORMED", step=3))
    vec("uuid-variant-c", "The UUID's variant nibble is c, not 8, 9, a or b (step 3).",
        VALID_ID.replace("-883f-", "-c83f-"), fail("ID_MALFORMED", step=3))
    vec("uaid-not-crockford", "The uaid holds 'u', which Crockford base32 excludes (step 3).",
        VALID_ID.replace("k3f9q2abcd", "k3f9q2abcu"), fail("ID_MALFORMED", step=3))
    vec("uaid-too-short", "A 9-character uaid (step 3).",
        VALID_ID.replace("k3f9q2abcd", "k3f9q2abc"), fail("ID_MALFORMED", step=3))
    vec("uuid-without-hyphens", "The UUID isn't in canonical 8-4-4-4-12 form (step 3).",
        "uk-1-k3f9q2abcd-1b4e28ba2fa141d2883f0016d3cca427", fail("ID_MALFORMED", step=3))
    long65 = VALID_ID + "-" + "0" * 12
    assert len(long65) == 65
    vec("65-characters", "65 characters: over the 64-character limit, so step 1 fails whatever the scheme.",
        long65, fail("ID_MALFORMED", step=1))
    long64 = VALID_ID + "-" + "0" * 11
    assert len(long64) == 64
    vec("64-characters", "64 characters passes step 1, but uk-1's body has an extra part, so step 3 fails.",
        long64, fail("ID_MALFORMED", step=3))
    vec("unknown-scheme", "Scheme zz-9 isn't in the registry (step 2), checked before the body is parsed.",
        VALID_ID.replace("uk-1-", "zz-9-"), fail("ID_SCHEME_UNKNOWN", step=2))
    vec("scheme-not-allowed", "uk-1 is registered, but this Application's id_schemes don't allow it (step 2).",
        VALID_ID, fail("ID_SCHEME_UNKNOWN", step=2), schemes=("uk-2",))
    vec("non-ascii", "A non-ASCII character: step 1 fails.", VALID_ID[:-1] + "é", fail("ID_MALFORMED", step=1))
    vec("trailing-newline", "A trailing newline: step 1 fails. Catches a '$' that matches before a final newline.",
        VALID_ID + "\n", fail("ID_MALFORMED", step=1))
    vec("space", "A space: step 1 allows printable ASCII without spaces (P).",
        VALID_ID.replace("-1b4e28ba", " 1b4e28ba"), fail("ID_MALFORMED", step=1))
    vec("scheme-only", "A scheme token with no body: step 1 fails.", "uk-1", fail("ID_MALFORMED", step=1))
    vec("empty", "The empty string: step 1 fails.", "", fail("ID_MALFORMED", step=1))
    vec("scheme-name-too-long", "A 9-letter scheme name; names are 1-8 letters (step 1).",
        "abcdefghi-1-" + VALID_ID[5:], fail("ID_MALFORMED", step=1))


# --------------------------------------------------------------------------------------------
# pure: envelopes and header rules (05 §2)


def check_header(id_, group, description, env_or_compact, expect):
    compact = env_or_compact if isinstance(env_or_compact, str) else env_or_compact.compact
    pure(id_, group, description, {"operation": "check_header", "envelope": compact}, expect)


def ok_header(env: Envelope) -> dict:
    return {"ok": True, "header": env.header}


def envelopes() -> None:
    g = "envelope"
    enroll = make_action("envelope/enroll", "enroll")
    verify = make_action("envelope/verify", "verify", vault_key=enroll.vault_key)
    delete = make_action("envelope/delete", "delete", vault_key=enroll.vault_key, case_id=enroll.case_id)
    for a, what in ((enroll, "an enrol of 5 templates"), (verify, "a verify of 2 samples"), (delete, "a delete")):
        pure(f"envelope-{a.type}-opens", g,
             f"The frozen envelope of {what} opens with the test key: the header passes the hardening, the "
             "content key unwraps with RSA-OAEP-256 (SHA-256, MGF1-SHA-256, empty label), and AES-256-GCM "
             "decrypts with the protected header's base64url ASCII as AAD.",
             {"operation": "open", "envelope": a.envelope.compact, "key": TEST_KEY},
             {"ok": True, "header": a.envelope.header, "plaintext": a.envelope.plaintext.decode("utf-8")})
    for a in (enroll, delete):
        env = a.envelope
        pure(f"envelope-{a.type}-seals", g,
             "Given the protected header, plaintext, CEK, IV and frozen encrypted key, sealing is deterministic. "
             f"Reproduces envelope-{a.type}-opens's envelope.",
             {"operation": "seal", "protected": env.protected, "plaintext": env.plaintext.decode("utf-8"),
              "cek": b64u(env.cek), "iv": b64u(env.iv), "encrypted_key": b64u(env.encrypted_key)},
             {"ok": True, "envelope": env.compact})

    # Tampering: the header is bound as AAD (SP1 finding 3).
    tampered_header = dict(enroll.envelope.header, vault_key=uk1(UAID_A, "envelope/tampered-key"))
    p = parts(enroll.envelope)
    tampered = ".".join([b64u(compact_json(tampered_header).encode())] + p[1:])
    pure("envelope-tampered-header", g,
         "envelope-enroll-opens with its header's vault_key changed and nothing else. The header still passes "
         "the hardening, but the AES-GCM tag fails: DECRYPT_FAILED.",
         {"operation": "open", "envelope": tampered, "key": TEST_KEY}, fail("DECRYPT_FAILED"))
    ct = bytearray(b64d(p[3]))
    ct[0] ^= 0x01
    pure("envelope-tampered-ciphertext", g, "envelope-enroll-opens with one ciphertext bit flipped: DECRYPT_FAILED.",
         {"operation": "open", "envelope": ".".join(p[:3] + [b64u(bytes(ct)), p[4]]), "key": TEST_KEY},
         fail("DECRYPT_FAILED"))
    mgf1 = make_header("enroll", action_id=uk1(UAID_A, "envelope/mgf1/action"),
                       vault_key=uk1(UAID_A, "envelope/mgf1/vault-key"), form_instance_id=uuid4_of("envelope/mgf1/form"),
                       case_id=uuid4_of("envelope/mgf1/case"), created_at=ts(minutes=-5), consent_ref=CONSENT,
                       model_sha256=enroll.header["model_sha256"], meta_sha256=enroll.header["meta_sha256"])
    env = seal("envelope/mgf1-sha1", mgf1, enroll.envelope.plaintext, alg="RSA-OAEP-256-MGF1-SHA1")
    pure("envelope-key-wrapped-mgf1-sha1", g,
         "The content key is wrapped with OAEP's SHA-256 digest but MGF1-SHA-1, the JVM and Android default "
         "(SP1 finding 1). KMS RSAES_OAEP_SHA_256 can't unwrap it, and neither may the test unwrap: DECRYPT_FAILED.",
         {"operation": "open", "envelope": env.compact, "key": TEST_KEY}, fail("DECRYPT_FAILED"))

    def variant(name, description, edit, code=None, *, raw=None):
        """One enrol envelope with its header edited, or sealed under the raw header text given."""
        if raw is not None:
            env = seal(f"envelope/{name}", raw, b'{"ver":1,"reason":"error"}')
        else:
            env = make_action(f"envelope/{name}", "enroll", edit_header=edit).envelope
        check_header(f"envelope-{name}", g, description, env, fail(code) if code else ok_header(env))
        return env

    for param, value in (("crit", ["type"]), ("zip", "DEF"), ("jku", "https://example.com/jwks"),
                         ("jwk", {"kty": "RSA"}), ("x5u", "https://example.com/x5u"), ("x5c", ["AA"])):
        variant(f"header-{param}", f"The header carries '{param}', which would change how the envelope is opened "
                f"or which key opens it: ENVELOPE_MALFORMED.", lambda h, p=param, v=value: h.update({p: v}),
                "ENVELOPE_MALFORMED")
    variant("header-unlisted-parameter", "The header carries an unlisted parameter, 'note': ENVELOPE_MALFORMED.",
            lambda h: h.update(note="x"), "ENVELOPE_MALFORMED")
    base = make_action("envelope/dup-base", "enroll")
    dup_top = compact_json(base.header).replace(
        '"attachments":[]', f'"vault_key":"{uk1(UAID_A, "envelope/dup")}","attachments":[]')
    variant("header-duplicate-key", "The header names 'vault_key' twice; two parsers could read different values: "
            "ENVELOPE_MALFORMED.", None, "ENVELOPE_MALFORMED", raw=dup_top)
    dup_ctx = compact_json(base.header).replace('"context":{', '"context":{"case_id":"other-case",')
    variant("header-duplicate-key-in-context", "'case_id' appears twice inside 'context'. Duplicates are refused at "
            "any level: ENVELOPE_MALFORMED.", None, "ENVELOPE_MALFORMED", raw=dup_ctx)
    variant("attachments-not-empty", "'attachments' isn't [] in version 1: ATTACHMENTS_NOT_SUPPORTED.",
            lambda h: h.update(attachments=[{"type": "image"}]), "ATTACHMENTS_NOT_SUPPORTED")
    variant("version-2", "'ver' is 2: UNSUPPORTED_VERSION.", lambda h: h.update(ver=2), "UNSUPPORTED_VERSION")
    variant("unknown-type", "'type' is 'reenroll': UNSUPPORTED_TYPE.", lambda h: h.update(type="reenroll"),
            "UNSUPPORTED_TYPE")
    variant("missing-kid", "A required parameter, 'kid', is missing: ENVELOPE_MALFORMED.",
            lambda h: h.pop("kid"), "ENVELOPE_MALFORMED")
    variant("wrong-alg", "'alg' is RSA-OAEP, not RSA-OAEP-256: ENVELOPE_MALFORMED.",
            lambda h: h.update(alg="RSA-OAEP"), "ENVELOPE_MALFORMED")
    variant("wrong-enc", "'enc' is A128GCM, not A256GCM: ENVELOPE_MALFORMED.",
            lambda h: h.update(enc="A128GCM"), "ENVELOPE_MALFORMED")
    variant("wrong-typ", "'typ' is JWT, not identity-action: ENVELOPE_MALFORMED.",
            lambda h: h.update(typ="JWT"), "ENVELOPE_MALFORMED")
    variant("context-not-object", "'context' is a string, not an object: ENVELOPE_MALFORMED.",
            lambda h: h.update(context="x"), "ENVELOPE_MALFORMED")
    variant("header-not-json", "The protected header decodes to text that isn't JSON: ENVELOPE_MALFORMED.",
            None, "ENVELOPE_MALFORMED", raw="not json")
    variant("header-not-object", "The protected header is a JSON array, not an object: ENVELOPE_MALFORMED.",
            None, "ENVELOPE_MALFORMED", raw='["alg","enc"]')

    p = parts(enroll.envelope)
    check_header("envelope-four-parts", g, "Four dot-separated parts, not five (the tag is missing): ENVELOPE_MALFORMED.",
                 ".".join(p[:4]), fail("ENVELOPE_MALFORMED"))
    check_header("envelope-header-padded", g, "The protected header is base64url with '=' padding; the compact "
                 "serialization has none: ENVELOPE_MALFORMED.",
                 ".".join([p[0] + "=" * (-len(p[0]) % 4 or 4)] + p[1:]), fail("ENVELOPE_MALFORMED"))

    # 192 KiB boundary (05 §2): exactly MAX_ENVELOPE passes, one more is ENVELOPE_TOO_LARGE.
    for target, name in ((MAX_ENVELOPE, "size-192kib"), (MAX_ENVELOPE + 1, "size-192kib-plus-one")):
        env, n = sized_envelope(f"envelope/{name}", target)
        assert len(env.compact) == target, (name, len(env.compact))
        desc = (f"A compact serialization of exactly {target} characters "
                + ("(192 KiB): at the cap, so it passes. " if target == MAX_ENVELOPE else "(192 KiB + 1): ENVELOPE_TOO_LARGE. ")
                + f"Its enrol record has {n} templates, more than the metadata's 32 captures allow, and trailing "
                "spaces; only the size rule is under test.")
        check_header(f"envelope-{name}", g, desc, env,
                     ok_header(env) if target == MAX_ENVELOPE else fail("ENVELOPE_TOO_LARGE"))


def sized_envelope(label: str, target: int) -> tuple[Envelope, int]:
    """An enrol envelope whose compact serialization is exactly `target` characters."""
    fixed = 4 + 512 + 16 + 22  # dots, encrypted key (384 bytes), IV, tag
    for pad in range(8):
        case_id = "size-boundary-case" + "x" * pad
        meta = "0" * 64
        header = make_header("enroll", action_id=uk1(UAID_A, f"{label}/action"), vault_key=uk1(UAID_A, f"{label}/vault-key"),
                             form_instance_id=uuid4_of(f"{label}/form"), case_id=case_id, created_at=ts(minutes=-5),
                             consent_ref=CONSENT, model_sha256=M1.model_sha256, meta_sha256=meta)
        h_len = len(b64u(compact_json(header).encode()))
        ct_len = target - fixed - h_len
        if ct_len % 4 == 1:
            continue  # no byte length gives this many base64url characters
        n_bytes = (3 * ct_len) // 4
        templates = 1
        while len(compact_json(enroll_record(label, n=templates + 1))) <= n_bytes:
            templates += 1
        text = compact_json(enroll_record(label, n=templates))
        plaintext = (text + " " * (n_bytes - len(text))).encode("utf-8")
        return seal(label, header, plaintext), templates
    raise AssertionError("no header padding reaches the target size")


def header_rules() -> None:
    g = "header-rules"

    def vec(name, description, type_, edit, code=None):
        kwargs = {}
        if type_ != "enroll":
            kwargs["vault_key"] = uk1(UAID_B, f"header-rules/{name}/referenced")
        env = make_action(f"header-rules/{name}", type_, edit_header=edit, **kwargs).envelope
        check_header(f"header-{name}", g, description, env, fail(code) if code else ok_header(env))

    def ctx(**changes):
        def edit(h):
            for k, v in changes.items():
                if v is None:
                    h["context"].pop(k, None)
                else:
                    h["context"][k] = v
        return edit

    vec("context-unknown-key", "An unknown key, 'device', inside the closed 'context': ENVELOPE_MALFORMED.",
        "enroll", ctx(device="x"), "ENVELOPE_MALFORMED")
    vec("case-id-space", "A case_id with a space: CONTEXT_INVALID.", "enroll", ctx(case_id="case 0001"), "CONTEXT_INVALID")
    vec("case-id-65", "A case_id of 65 characters: CONTEXT_INVALID.", "enroll", ctx(case_id="c" * 65), "CONTEXT_INVALID")
    vec("case-id-64", "A case_id of 64 characters: valid.", "enroll", ctx(case_id="c" * 64))
    vec("case-id-empty", "An empty case_id: CONTEXT_INVALID.", "enroll", ctx(case_id=""), "CONTEXT_INVALID")
    vec("case-id-trailing-newline", "A case_id ending in a newline: CONTEXT_INVALID. Catches a pattern '$' that "
        "matches before a final newline.", "enroll", ctx(case_id="case-0001\n"), "CONTEXT_INVALID")
    vec("case-id-missing", "'context' has no case_id. Read as CONTEXT_INVALID, as a missing consent_ref is "
        "CONSENT_REF_INVALID (P; see the PR's spec notes).", "enroll", ctx(case_id=None), "CONTEXT_INVALID")
    vec("form-instance-id-uppercase", "An uppercase form_instance_id: CONTEXT_INVALID.", "enroll",
        ctx(form_instance_id=uuid4_of("header-rules/upper").upper()), "CONTEXT_INVALID")
    vec("created-at-no-fraction", "created_at with no fractional digits, as Java's Instant.toString() writes "
        "for a whole second: valid.", "enroll", ctx(created_at="2027-01-15T08:55:00Z"))
    vec("created-at-3-digits", "created_at with 3 fractional digits, as producers write: valid.", "enroll",
        ctx(created_at="2027-01-15T08:55:00.120Z"))
    vec("created-at-9-digits", "created_at with 9 fractional digits: valid.", "enroll",
        ctx(created_at="2027-01-15T08:55:00.123456789Z"))
    vec("created-at-10-digits", "created_at with 10 fractional digits: CONTEXT_INVALID.", "enroll",
        ctx(created_at="2027-01-15T08:55:00.1234567891Z"), "CONTEXT_INVALID")
    vec("created-at-no-z", "created_at without 'Z': CONTEXT_INVALID.", "enroll",
        ctx(created_at="2027-01-15T08:55:00.120"), "CONTEXT_INVALID")
    vec("created-at-offset", "created_at with '+00:00' instead of 'Z': CONTEXT_INVALID.", "enroll",
        ctx(created_at="2027-01-15T08:55:00.120+00:00"), "CONTEXT_INVALID")
    vec("consent-ref-on-verify", "A consent_ref on a verify: CONSENT_REF_INVALID.", "verify",
        ctx(consent_ref=CONSENT), "CONSENT_REF_INVALID")
    vec("consent-ref-on-delete", "A consent_ref on a delete: CONSENT_REF_INVALID.", "delete",
        ctx(consent_ref=CONSENT), "CONSENT_REF_INVALID")
    vec("consent-ref-missing-on-enroll", "An enrol with no consent_ref: CONSENT_REF_INVALID.", "enroll",
        ctx(consent_ref=None), "CONSENT_REF_INVALID")
    vec("consent-ref-malformed", "An enrol whose consent_ref has a space: CONSENT_REF_INVALID.", "enroll",
        ctx(consent_ref="palm consent"), "CONSENT_REF_INVALID")
    vec("meta-sha256-on-delete", "A delete carrying meta_sha256: ENVELOPE_MALFORMED.", "delete",
        lambda h: h.update(meta_sha256="0" * 64), "ENVELOPE_MALFORMED")
    vec("model-sha256-on-delete", "A delete carrying model_sha256: ENVELOPE_MALFORMED.", "delete",
        lambda h: h.update(model_sha256=M1.model_sha256), "ENVELOPE_MALFORMED")
    vec("model-sha256-missing-on-verify", "A verify with no model_sha256: ENVELOPE_MALFORMED.", "verify",
        lambda h: h.pop("model_sha256"), "ENVELOPE_MALFORMED")
    vec("meta-sha256-missing-on-enroll", "An enrol with no meta_sha256: ENVELOPE_MALFORMED.", "enroll",
        lambda h: h.pop("meta_sha256"), "ENVELOPE_MALFORMED")
    vec("model-sha256-uppercase", "model_sha256 in uppercase hex: ENVELOPE_MALFORMED.", "enroll",
        lambda h: h.update(model_sha256=h["model_sha256"].upper()), "ENVELOPE_MALFORMED")
    vec("verify-valid", "A valid verify header: no consent_ref, both hashes present.", "verify", lambda h: None)
    vec("delete-valid", "A valid delete header: no consent_ref and neither hash.", "delete", lambda h: None)


# --------------------------------------------------------------------------------------------
# pure: sealed records (05 §3)


def records() -> None:
    g = "records"

    def vec(name, description, type_, record, expect, header_model=M1.model_sha256):
        text = record if isinstance(record, str) else compact_json(record)
        inputs = {"operation": "check_record", "type": type_, "record": text,
                  "header_model_sha256": header_model if type_ != "delete" else None}
        pure(f"records-{name}", g, description, inputs, expect)

    bad = fail("RECORD_INVALID")
    e = enroll_record("records/enroll")
    v = verify_record("records/verify")
    vec("enroll-valid", "A valid enrol record: one hand, the built-in strategy, 5 posed templates of 512 "
        "L2-normalised float32 values.", "enroll", e, {"ok": True})
    vec("verify-valid", "A valid verify record: 2 left-hand samples.", "verify", v, {"ok": True})
    vec("delete-valid", "A valid delete record.", "delete", delete_record(), {"ok": True})
    vec("delete-with-note", "A delete record with a 200-character note.", "delete",
        delete_record("other", "n" * 200), {"ok": True})
    vec("delete-note-201", "A delete note of 201 characters.", "delete", delete_record("other", "n" * 201), bad)
    vec("delete-unknown-reason", "A delete reason outside 05 §3.3's list.", "delete", delete_record("changed_mind"), bad)

    def edited(base, fn):
        r = copy.deepcopy(base)
        fn(r)
        return r

    vec("enroll-wrong-dimension", "One template has 511 values, not embedding_dim (512).", "enroll",
        edited(e, lambda r: r["templates"][2].update(vector=embedding("records/511", dim=511))), bad)
    vec("verify-wrong-dimension", "One sample has 513 values.", "verify",
        edited(v, lambda r: r["samples"][0].update(vector=embedding("records/513", dim=513))), bad)
    vec("enroll-not-normalised", "One template's L2 norm is 1.01: |‖v‖ − 1| is not below 1e-3.", "enroll",
        edited(e, lambda r: r["templates"][1].update(vector=embedding("records/norm-1.01", norm=1.01))), bad)
    vec("enroll-within-tolerance", "One template's L2 norm is 1.0005, within 1e-3: valid.", "enroll",
        edited(e, lambda r: r["templates"][1].update(vector=embedding("records/norm-1.0005", norm=1.0005))), {"ok": True})
    vec("enroll-nan", "One template holds a NaN, so its norm is NaN. A check written as 'reject if |‖v‖ − 1| "
        ">= 1e-3' would let it through.", "enroll",
        edited(e, lambda r: r["templates"][0].update(vector=embedding("records/nan", nan=True))), bad)
    vec("enroll-missing-hand", "An enrol record with no 'hand'.", "enroll", edited(e, lambda r: r.pop("hand")), bad)
    vec("enroll-hands-list", "An enrol record with a 'hands' list instead of 'hand': one hand per record (D48).",
        "enroll", edited(e, lambda r: (r.pop("hand"), r.update(hands=["left"]))), bad)
    vec("enroll-missing-strategy", "An enrol record with no 'strategy'.", "enroll",
        edited(e, lambda r: r.pop("strategy")), bad)
    vec("enroll-strategy-pattern", "A strategy outside [a-z0-9._-]{1,64}.", "enroll",
        edited(e, lambda r: r.update(strategy="Palm Enrol v1")), bad)
    vec("enroll-model-mismatch", "The record's model.model_sha256 differs from the header's.", "enroll", e, bad,
        header_model=M2.model_sha256)
    vec("enroll-pose-null", "Every template's pose is null, as for unguided captures: valid.", "enroll",
        edited(e, lambda r: [t.update(pose=None) for t in r["templates"]]), {"ok": True})
    vec("enroll-pose-index", "A template's pose is an index (2), as before D49: invalid.", "enroll",
        edited(e, lambda r: r["templates"][0].update(pose=2)), bad)
    vec("enroll-no-templates", "An enrol record with no templates.", "enroll", edited(e, lambda r: r.update(templates=[])), bad)
    vec("enroll-unknown-field", "An enrol record with an unknown field: records aren't allow-lists, so readers "
        "ignore it (05 conventions).", "enroll", edited(e, lambda r: r.update(future_field={"x": 1})), {"ok": True})
    vec("enroll-encoding-i8s", "encoding 'i8s', which version 1 doesn't implement.", "enroll",
        edited(e, lambda r: r["model"].update(encoding="i8s")), bad)
    vec("enroll-vector-not-base64url", "A template vector in standard base64 ('+' and '/', with padding).", "enroll",
        edited(e, lambda r: r["templates"][0].update(
            vector=base64.b64encode(b64d(r["templates"][0]["vector"])).decode())), bad)
    vec("verify-no-samples", "A verify record with no samples.", "verify", edited(v, lambda r: r.update(samples=[])), bad)
    vec("verify-two-hands", "A verify record with a left and a right sample. The record is valid; what the "
        "matcher does with a mix of hands is its own (V2).", "verify",
        verify_record("records/verify-two", hands=("left", "right")), {"ok": True})
    vec("not-json", "Plaintext that isn't JSON.", "enroll", "not json", bad)


# --------------------------------------------------------------------------------------------
# pure: metadata (05 §4)


def metadata() -> None:
    g = "metadata"

    def vec(name, description, type_, text, expect, *, meta_sha256=None, model_sha256=M1.model_sha256):
        if meta_sha256 is None and text is not None:
            meta_sha256 = sha256_hex(text.encode("utf-8"))
        header = {"meta_sha256": meta_sha256, "model_sha256": model_sha256} if type_ != "delete" else {}
        pure(f"metadata-{name}", g, description,
             {"operation": "check_metadata", "type": type_, "metadata": text, "header": header}, expect)

    bad = fail("META_INVALID")
    enroll = metadata_doc("enroll", enroll_record("metadata/enroll"))
    verify = metadata_doc("verify", verify_record("metadata/verify"))

    def edited(base, fn):
        doc = copy.deepcopy(base)
        fn(doc)
        return compact_json(doc)

    e_text, v_text = compact_json(enroll), compact_json(verify)
    vec("enroll-valid", "A valid metadata-enroll v1 document, with its meta_sha256.", "enroll", e_text,
        {"ok": True, "meta_sha256": sha256_hex(e_text.encode())})
    vec("verify-valid", "A valid metadata-verify v1 document, with its meta_sha256.", "verify", v_text,
        {"ok": True, "meta_sha256": sha256_hex(v_text.encode())})
    two = compact_json(metadata_doc("verify", verify_record("metadata/verify-two", hands=("left", "right"))))
    vec("verify-two-hands", "A verify of a left and a right sample: hands has both.", "verify", two, {"ok": True})
    vec("reserialised", "enroll-valid's content re-serialised with indentation: the same JSON, different bytes, so "
        "it doesn't hash to the header's meta_sha256.", "enroll", json.dumps(enroll, indent=2),
        fail("META_MISMATCH"), meta_sha256=sha256_hex(e_text.encode()))
    vec("missing", "An enrol submitted without its metadata document.", "enroll", None, fail("META_MISSING"),
        meta_sha256=sha256_hex(e_text.encode()))
    vec("on-delete", "A delete submitted with a metadata document (07 §3.3 step 12).", "delete", e_text, bad)
    for size, name in ((MAX_METADATA, "exactly-1mib"), (MAX_METADATA + 1, "over-1mib")):
        padded = e_text + " " * (size - len(e_text))
        vec(name, f"enroll-valid padded with trailing spaces to {size} bytes"
            + (": at the cap, so it passes." if size == MAX_METADATA else ": META_TOO_LARGE."),
            "enroll", padded, {"ok": True} if size == MAX_METADATA else fail("META_TOO_LARGE"))
    vec("landmarks", "An unknown field holding hand landmarks: biometric, never metadata (05 §4, §11 item 8).",
        "enroll", edited(enroll, lambda d: d.update(landmarks=[[0.1, 0.2, 0.0]] * 21)), bad)
    vec("presence-score", "A capture with presence_score, dropped in D49.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(presence_score=0.9)), bad)
    vec("capture-pose-index", "A capture with a 'pose' index, dropped in D49.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(pose=0)), bad)
    vec("unguided-capture", "A capture of an unguided photo: both outline fields null.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(outline_rotation=None, outline_scale=None)), {"ok": True})
    vec("outline-half-null", "outline_rotation null but outline_scale set: the two are null together (P).",
        "enroll", edited(enroll, lambda d: d["captures"][0].update(outline_rotation=None)), bad)
    vec("handedness-lowercase", "handedness 'left': MediaPipe's casing is 'Left', verbatim.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(handedness="left")), bad)
    vec("handedness-null", "handedness and handedness_score both null: valid.", "verify",
        edited(verify, lambda d: d["captures"][0].update(handedness=None, handedness_score=None)), {"ok": True})
    vec("self-consistency-on-verify", "self_consistency on a verify document.", "verify",
        edited(verify, lambda d: d.update(self_consistency=0.8)), bad)
    vec("enroll-two-hands", "Two hands on an enrol document.", "enroll",
        edited(enroll, lambda d: d.update(hands=["left", "right"])), bad)
    vec("enroll-missing-self-consistency", "An enrol document without self_consistency.", "enroll",
        edited(enroll, lambda d: d.pop("self_consistency")), bad)
    vec("abi-unknown", "device.abi 'arm64', outside the four ABIs.", "enroll",
        edited(enroll, lambda d: d["device"].update(abi="arm64")), bad)
    vec("outline-rotation-360", "outline_rotation 360, above 359.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(outline_rotation=360)), bad)
    vec("outline-scale-zero", "outline_scale 0; it must be above 0.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(outline_scale=0)), bad)
    vec("outline-scale-4", "outline_scale 4, the maximum: valid.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(outline_scale=4)), {"ok": True})
    vec("handedness-score-above-1", "handedness_score 1.01.", "enroll",
        edited(enroll, lambda d: d["captures"][0].update(handedness_score=1.01)), bad)
    vec("captures-33", "33 captures; at most 32.", "enroll",
        edited(enroll, lambda d: d.update(captures=[capture("left", i, None) for i in range(33)])), bad)
    vec("sdk-int-20", "device.sdk_int 20, below 21.", "enroll", edited(enroll, lambda d: d["device"].update(sdk_int=20)), bad)
    vec("version-not-printable", "commcare_version holds a tab, outside printable ASCII.", "enroll",
        edited(enroll, lambda d: d.update(commcare_version="2.66\t0")), bad)
    vec("hands-repeated", "hands ['left', 'left'] on a verify: values are unique.", "verify",
        edited(verify, lambda d: d.update(hands=["left", "left"])), bad)
    vec("ver-2", "Metadata 'ver' 2, which this version doesn't know.", "enroll", edited(enroll, lambda d: d.update(ver=2)), bad)
    dup = e_text.replace('"strategy":', '"strategy":"palm.other.v1","strategy":', 1)
    vec("duplicate-key", "'strategy' appears twice. A duplicate key is META_INVALID.", "enroll", dup, bad)
    other_model = edited(enroll, lambda d: d.update(model_sha256=M2.model_sha256))
    vec("model-mismatch", "The document hashes to meta_sha256 and passes its schema, but its model_sha256 differs "
        "from the header's: META_MISMATCH.", "enroll", other_model, fail("META_MISMATCH"))


# --------------------------------------------------------------------------------------------
# pure: model_sha256 and manifests (05 §8)


INSTALLED = {"identity_app_version_code": 5, "mediapipe": "1.1.1"}


def manifests() -> None:
    g = "manifest"
    role_files = [{"role": role, "sha256": M1.role_hashes[role]} for role in MODEL_ROLES]
    pure("manifest-model-sha256", g, "model_sha256 of the synthetic test bundle: SHA-256 of one line "
         "'<role> <sha256>\\n' per model role, sorted by role.",
         {"operation": "model_sha256", "files": role_files},
         {"ok": True, "model_sha256": M1.model_sha256, "hashed_text": M1.hashed_text})
    pure("manifest-model-sha256-any-order", g, "The same roles listed in another order give the same model_sha256.",
         {"operation": "model_sha256", "files": list(reversed(role_files))},
         {"ok": True, "model_sha256": M1.model_sha256, "hashed_text": M1.hashed_text})
    pure("manifest-model-sha256-missing-role", g, "No landmarker: each model role must appear exactly once.",
         {"operation": "model_sha256", "files": [f for f in role_files if f["role"] != "landmarker"]},
         fail("MANIFEST_INVALID"))
    pure("manifest-model-sha256-duplicate-role", g, "model_config twice: each model role must appear exactly once.",
         {"operation": "model_sha256", "files": role_files + [role_files[2]]}, fail("MANIFEST_INVALID"))

    def bundle_vec(name, description, manifest_text, expect, *, files=None, config=None, installed=INSTALLED):
        bundle_sha = sha256_hex(manifest_text.encode("utf-8"))
        config = config or {"sha256": bundle_sha, "model_sha256": M1.model_sha256}
        pure(f"manifest-{name}", g, description,
             {"operation": "verify_bundle", "config_resource": config, "manifest": manifest_text,
              "files": files if files is not None else M1.file_contents(), "installed": installed}, expect)
        return bundle_sha

    def ok(text):
        return {"ok": True, "bundle_sha256": sha256_hex(text.encode()), "model_sha256": M1.model_sha256}

    base_text = M1.manifest_text
    bundle_vec("bundle-valid", "The synthetic test bundle verifies: manifest hash, file hashes and sizes, "
               "model_sha256, and requires.", base_text, ok(base_text))
    req_text = Bundle.text(M1.manifest(requires={"mediapipe": "1.1.1", "min_identity_app_version_code": 4}))
    bundle_vec("requires-changed", "manifest-bundle-valid with only requires.min_identity_app_version_code "
               "changed (3 → 4): bundle_sha256 changes, model_sha256 doesn't.", req_text, ok(req_text))
    prov = M1.manifest()
    prov["provenance"] = dict(prov["provenance"], source_run="synthetic-rerun")
    prov_text = Bundle.text(prov)
    bundle_vec("provenance-changed", "manifest-bundle-valid with only provenance.source_run changed: "
               "bundle_sha256 changes, model_sha256 doesn't.", prov_text, ok(prov_text))
    tampered = M1.file_contents()
    weights = bytearray(b64d(tampered["synthetic_weights.bin"]))
    weights[0] ^= 0x20
    tampered["synthetic_weights.bin"] = b64u(bytes(weights))
    bundle_vec("file-tampered", "One byte of the weights file changed (same size).", base_text,
               fail("FILE_SHA256_MISMATCH"), files=tampered)
    sized = M1.manifest()
    sized["files"][1] = dict(sized["files"][1], size=sized["files"][1]["size"] + 1)
    bundle_vec("file-size-wrong", "The manifest lists the landmarker one byte larger than it is.",
               Bundle.text(sized), fail("FILE_SIZE_MISMATCH"))
    missing = M1.file_contents()
    missing.pop("synthetic_landmarker.task")
    bundle_vec("file-missing", "A file the manifest lists isn't in the bundle.", base_text, fail("FILE_MISSING"),
               files=missing)
    wrong = Bundle.text(M1.manifest(model_sha256=M2.model_sha256))
    bundle_vec("model-sha256-wrong", "The manifest's model_sha256 doesn't match its files' roles and hashes.",
               wrong, fail("MODEL_SHA256_MISMATCH"),
               config={"sha256": sha256_hex(wrong.encode()), "model_sha256": M2.model_sha256})
    bundle_vec("config-model-sha256-differs", "The manifest is sound, but the config's resources[].model_sha256 "
               "names another model (06 §6 step 4).", base_text, fail("MODEL_SHA256_MISMATCH"),
               config={"sha256": M1.bundle_sha256, "model_sha256": M2.model_sha256})
    bundle_vec("bundle-sha256-mismatch", "The manifest doesn't hash to the config's resources[].sha256.",
               base_text, fail("BUNDLE_SHA256_MISMATCH"),
               config={"sha256": M2.bundle_sha256, "model_sha256": M1.model_sha256})
    bundle_vec("requires-unmet-app-version", "The installed identity app's versionCode (2) is below "
               "min_identity_app_version_code (3).", base_text, fail("REQUIRES_UNMET"),
               installed=dict(INSTALLED, identity_app_version_code=2))
    bundle_vec("requires-unmet-mediapipe", "The identity app's MediaPipe (1.1.0) is below requires.mediapipe (1.1.1).",
               base_text, fail("REQUIRES_UNMET"), installed=dict(INSTALLED, mediapipe="1.1.0"))
    short = Bundle.text(M1.manifest(requires={"mediapipe": "1.1", "min_identity_app_version_code": 3}))
    bundle_vec("requires-mediapipe-missing-part", "requires.mediapipe '1.1' against an installed '1.1.0': a "
               "missing part counts as 0, so it is met.", short, ok(short))
    numeric = Bundle.text(M1.manifest(requires={"mediapipe": "1.9.0", "min_identity_app_version_code": 3}))
    bundle_vec("requires-mediapipe-numeric", "requires.mediapipe '1.9.0' against an installed '1.10.0': parts "
               "compare as numbers, not text, so it is met.", numeric, ok(numeric),
               installed=dict(INSTALLED, mediapipe="1.10.0"))
    no_req = M1.manifest()
    no_req.pop("requires")
    bundle_vec("manifest-invalid", "A manifest without 'requires' fails its schema.", Bundle.text(no_req),
               fail("MANIFEST_INVALID"))


# --------------------------------------------------------------------------------------------
# pure: the Application config (07 §3.2; 06 §9.2's fixtures)


def config_doc(**overrides) -> dict:
    config = {
        "config_ver": 1, "application_id": APP_A, "environment": "local", "status": "on",
        "vault": {"vault_id": VAULT_A},
        "member": {"uaid": UAID_A, "role": "worker", "state": "active"},
        "id_schemes": ["uk-1"],
        "modalities": [{"type": "palm", "actions": ["enroll", "verify"], "mode": "async", "hand": "either",
                        "enrol_strategy": None, "verify_strategy": None}],
        "encryption": {"kid": KID_A, "alg": "RSA-OAEP-256+A256GCM", "public_key": b64u(FROZEN.public_spki),
                       "signature": None},
        "capture_app": {"package": "com.dimagi.connectid.identity",
                        "cert_sha256": [sha256_hex(b"identity-protocols synthetic signing certificate")],
                        "min_version_code": 3},
        "resources": [{"id": RES_A, "name": M1.name, "version": M1.version, "sha256": M1.bundle_sha256,
                       "model_sha256": M1.model_sha256, "size": M1.size, "requires": dict(M1.requires)}],
    }
    config.update(overrides)
    return config


def validate(id_, group, description, schema, document, valid: bool) -> None:
    pure(id_, group, description, {"operation": "validate", "schema": schema, "document": document}, {"ok": valid})


def configs() -> None:
    g = "config"

    def vec(name, description, doc, valid=True):
        validate(f"config-{name}", g, description, "config.v1", doc, valid)

    def modality(**changes):
        return [dict(config_doc()["modalities"][0], **changes)]

    vec("on", "An Application that is on, with the test transport key and the synthetic bundle.", config_doc())
    vec("draining", "status 'draining': callouts unavailable, uploads still accepted.", config_doc(status="draining"))
    vec("off", "status 'off'.", config_doc(status="off"))
    vec("removed", "status 'removed': the vault was removed.", config_doc(status="removed"))
    vec("member-revoked", "member.state 'revoked', within the 14-day grace.",
        config_doc(member={"uaid": UAID_A, "role": "worker", "state": "revoked"}))
    vec("encryption-null", "encryption null: a retired key awaits its replacement.", config_doc(encryption=None))
    vec("signature-non-null", "encryption.signature set to an object. Reserved (D46): readers accept any value.",
        config_doc(encryption=dict(config_doc()["encryption"], signature={"alg": "future", "value": "AA"})))
    for hand in ("left", "right", "either"):
        vec(f"hand-{hand}", f"modalities[].hand '{hand}'.", config_doc(modalities=modality(hand=hand)))
    vec("strategies-named", "The Application names an enrolment and a verification strategy.",
        config_doc(modalities=modality(enrol_strategy="palm.enrol.operator.v1", verify_strategy="palm.verify.v1")))
    absent = config_doc()
    absent["modalities"] = [{k: v for k, v in absent["modalities"][0].items() if not k.endswith("_strategy")}]
    vec("strategies-absent", "No strategy fields: absent means the built-in strategies.", absent)
    vec("unknown-field", "An unknown top-level field: the config isn't an allow-list, so readers ignore it.",
        config_doc(future_field={"x": 1}))
    vec("config-ver-2", "config_ver 2: unusable to a version-1 reader (update_required).", config_doc(config_ver=2), False)
    vec("alg-key-alg", "encryption.alg is the key's own 'RSA-OAEP-256', not the constant "
        "'RSA-OAEP-256+A256GCM' (review B2.5).",
        config_doc(encryption=dict(config_doc()["encryption"], alg="RSA-OAEP-256")), False)
    vec("hand-both", "modalities[].hand 'both' isn't one of left, right, either.",
        config_doc(modalities=modality(hand="both")), False)
    vec("kid-at-rest", "encryption.kid names an at-rest key (':r1'); the config carries a transport key.",
        config_doc(encryption=dict(config_doc()["encryption"], kid=f"{VAULT_A}:r1")), False)
    validate("config-response", g, "The GET identity/applications/ response with one config.",
             "config-response.v1", {"applications": [config_doc()]}, True)
    validate("config-response-empty", g, "No memberships: an empty list.", "config-response.v1", {"applications": []}, True)


# --------------------------------------------------------------------------------------------
# pure: queue messages (07 §6.2-§6.3) and results (05 §6)


def command(name: str, args: dict, label: str, at: str, issuer=("personalid_admin", "1")) -> dict:
    return {"ver": 1, "type": "command", "command_id": uuid4_of(f"{label}/command"), "command": name,
            "issued_at": at, "issued_by": {"kind": issuer[0], "ref": issuer[1]}, "args": args}


def command_result(cmd: dict, at: str, status="ok", code=None, result=None) -> dict:
    return {"ver": 1, "type": "command_result", "command_id": cmd["command_id"], "command": cmd["command"],
            "status": status, "code": code, "processed_at": at, "result": result}


def flag(code: str, label: str, a: Action, at: str, submitter: str, related: str | None = None) -> dict:
    notice = {"ver": 1, "type": "flag", "flag_id": uuid4_of(f"{label}/flag"), "code": code, "vault_id": VAULT_A,
              "application_id": APP_A, "submitter_uaid": submitter, "received_at": at, "action_type": a.type,
              "action_id": a.action_id, "vault_key": a.vault_key}
    if related:
        notice["related_action_id"] = related
    notice["envelope_sha256"] = a.envelope.sha256
    return notice


def result(a: Action, at: str, status="ok", code=None, **body) -> dict:
    r = {"ver": 1, "action_id": a.action_id, "type": a.type, "vault_key": a.vault_key, "status": status,
         "code": code, "processed_at": at}
    r.update(body)
    return r


def action_result(a: Action, at: str, status="ok", code=None, **body) -> dict:
    return {"ver": 1, "type": "action_result", "action_id": a.action_id, "result": result(a, at, status, code, **body)}


def messages() -> None:
    g = "messages"
    a = make_action("messages/enroll", "enroll")
    at = ts(minutes=1)

    def vec(name, description, schema, doc, valid=True):
        validate(f"messages-{name}", g, description, schema, doc, valid)

    vec("inbox-action", "An inbox action: envelope, submitter's uaid and received_at.", "inbox.v1", a.inbox(at))
    cmds = {
        "create_vault": {"vault_id": VAULT_A, "applications": [{"application_id": APP_A, "id_schemes": ["uk-1"]}]},
        "register_application": {"vault_id": VAULT_A, "application_id": APP_B, "id_schemes": ["uk-1"]},
        "delete_entry": {"vault_id": VAULT_A, "application_id": APP_A, "vault_key": a.vault_key,
                         "reason": "consent_withdrawn"},
        "retire_transport_key": {"vault_id": VAULT_A, "kid": KID_A, "retired_at": at},
        "register_model": M1.register_args(),
    }
    results = {
        "create_vault": {"kid": KID_A},
        "register_application": {},
        "delete_entry": {"tombstoned": True, "pre_tombstoned": False},
        "retire_transport_key": {"retired_kid": KID_A, "new_kid": KID_A2},
        "register_model": {"model_sha256": M1.model_sha256, "default_threshold": M1.threshold},
    }
    built = {}
    for name, args in cmds.items():
        issuer = ("identity_client", "7") if name in ("create_vault", "register_application") else ("personalid_admin", "1")
        built[name] = cmd = command(name, args, f"messages/{name}", at, issuer)
        slug = name.replace("_", "-")
        vec(f"inbox-command-{slug}", f"An inbox {name} command.", "inbox.v1", cmd)
        vec(f"outbox-command-result-{slug}", f"The vault's ok command_result for {name}, with its result shape.",
            "outbox.v1", command_result(cmd, ts(minutes=2), result=results[name]))
    vec("inbox-flag-collision", "A flag notice for an ID collision, naming the earlier action.", "inbox.v1",
        flag("ID_COLLISION", "messages/flag", a, at, UAID_B, related=uk1(UAID_A, "messages/earlier")))
    vec("inbox-flag-not-owned", "A flag notice for ID_NOT_OWNED.", "inbox.v1",
        flag("ID_NOT_OWNED", "messages/flag2", a, at, UAID_B))
    vec("inbox-unknown-type", "An inbox message of unknown type.", "inbox.v1", {"ver": 1, "type": "status"}, False)
    vec("inbox-unknown-command", "A command this version doesn't define.", "inbox.v1",
        dict(built["delete_entry"], command="purge_everything"), False)
    vec("inbox-issued-by-integer", "issued_by.ref as an integer; it is a decimal string (review B1.2).", "inbox.v1",
        dict(built["delete_entry"], issued_by={"kind": "personalid_admin", "ref": 1}), False)
    vec("inbox-delete-entry-bad-reason", "delete_entry with a reason outside 05 §3.3's list.", "inbox.v1",
        dict(built["delete_entry"], args=dict(cmds["delete_entry"], reason="changed_mind")), False)
    two_roles = M1.register_args()
    two_roles["files"] = two_roles["files"][:2]
    vec("inbox-register-model-two-roles", "register_model naming only two of the three model roles.", "inbox.v1",
        dict(built["register_model"], args=two_roles), False)
    vec("inbox-flag-unflagged-code", "A flag notice with KEY_UNKNOWN, which isn't a flagged code.", "inbox.v1",
        flag("KEY_UNKNOWN", "messages/flag3", a, at, UAID_B), False)
    no_related = flag("ID_COLLISION", "messages/flag4", a, at, UAID_B)
    vec("inbox-flag-collision-without-related", "An ID_COLLISION flag notice that doesn't name the earlier action.",
        "inbox.v1", no_related, False)

    done = ts(minutes=2)
    vec("outbox-action-result", "An outbox action_result wrapping an ok enrol result.", "outbox.v1",
        action_result(a, done, model_sha256=M1.model_sha256, enroll={"hand": "left", "templates_stored": 5}))
    vec("outbox-command-result-rejected", "register_model rejected with MODEL_INVALID; result is null.", "outbox.v1",
        command_result(built["register_model"], done, "rejected", "MODEL_INVALID"))
    vec("outbox-command-result-error", "A command that failed permanently: status error.", "outbox.v1",
        command_result(built["create_vault"], done, "error"))
    vec("outbox-command-result-unlisted-code", "A rejected command with a code the list doesn't have yet, which "
        "matches the pattern: valid, so it doesn't go to the DLQ (P).", "outbox.v1",
        command_result(built["delete_entry"], done, "rejected", "VAULT_DRAINING"))
    vec("outbox-command-result-ok-with-code", "An ok command_result carrying a code.", "outbox.v1",
        command_result(built["register_application"], done, "ok", "ARGS_INVALID", {}), False)
    vec("outbox-command-result-rejected-with-result", "A rejected command_result carrying a result object.",
        "outbox.v1", command_result(built["register_model"], done, "rejected", "MODEL_INVALID",
                                    results["register_model"]), False)
    published = {"ver": 1, "type": "transport_key_published", "vault_id": VAULT_A, "kid": KID_A, "alg": "RSA-OAEP-256",
                 "public_key": b64u(FROZEN.public_spki), "signature": None, "published_at": done,
                 "command_id": built["create_vault"]["command_id"]}
    vec("outbox-transport-key-published", "A transport key published after create_vault.", "outbox.v1", published)
    vec("outbox-transport-key-published-config-alg", "transport_key_published with the config's constant alg; the "
        "key's own alg is RSA-OAEP-256 (review B2.5).", "outbox.v1",
        dict(published, alg="RSA-OAEP-256+A256GCM"), False)
    vec("outbox-entry-reinstated-action", "An undo of a device delete, naming the delete's action_id.", "outbox.v1",
        {"ver": 1, "type": "entry_reinstated", "vault_id": VAULT_A, "vault_key": a.vault_key,
         "undone": uk1(UAID_A, "messages/delete"), "occurred_at": done})
    vec("outbox-entry-reinstated-command", "An undo of an admin delete, naming its command_id.", "outbox.v1",
        {"ver": 1, "type": "entry_reinstated", "vault_id": VAULT_A, "vault_key": a.vault_key,
         "undone": built["delete_entry"]["command_id"], "occurred_at": done})
    vec("outbox-vault-removed", "The vault was removed.", "outbox.v1",
        {"ver": 1, "type": "vault_removed", "vault_id": VAULT_A, "removed_at": done})
    vec("outbox-unknown-type", "An outbox message of unknown type: PersonalID leaves it for the DLQ.", "outbox.v1",
        {"ver": 1, "type": "entry_purged", "vault_id": VAULT_A}, False)
    vec("outbox-missing-wrapper", "An action_result without the {ver, type} wrapper (review B1.2).", "outbox.v1",
        {k: v for k, v in action_result(a, done, model_sha256=M1.model_sha256,
                                        enroll={"hand": "left", "templates_stored": 5}).items() if k != "ver"}, False)


def results() -> None:
    g = "results"
    e = make_action("results/enroll", "enroll")
    v = make_action("results/verify", "verify", vault_key=e.vault_key)
    d = make_action("results/delete", "delete", vault_key=e.vault_key)
    at = ts(minutes=3)
    pairs = [{"sample": 0, "pose": {"rotation": 0, "scale": 1.0}, "score": 0.3517},
             {"sample": 0, "pose": {"rotation": 90, "scale": 1.0}, "score": 0.4123}]

    def vec(name, description, doc, valid=True):
        validate(f"results-{name}", g, description, "result.v1", doc, valid)

    vec("ok-enroll", "status ok, type enroll.", result(e, at, model_sha256=M1.model_sha256,
                                                       enroll={"hand": "left", "templates_stored": 5}))
    vec("ok-verify-pairs", "status ok, type verify, with pairs (05 §6's example shape).",
        result(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4123, "threshold": 0.5,
                                                            "pairs": pairs}))
    vec("ok-verify-no-pairs", "status ok, type verify, without the optional pairs; decision no_match.",
        result(v, at, model_sha256=M1.model_sha256, verify={"decision": "no_match", "score": 0.21, "threshold": 0.5}))
    vec("ok-delete", "status ok, type delete.", result(d, at, delete={"tombstoned": True}))
    vec("rejected", "status rejected with a code: a verify of the wrong hand.", result(v, at, "rejected", "HAND_MISMATCH"))
    vec("rejected-unparsed-header", "status rejected for an envelope whose header the vault couldn't parse: "
        "type and vault_key are null (P).",
        dict(result(v, at, "rejected", "ENVELOPE_MALFORMED"), type=None, vault_key=None))
    vec("error", "status error: a permanent failure, with no code.", result(e, at, "error"))
    vec("error-with-code", "status error with a code.", result(e, at, "error", "INTERNAL_ERROR"))
    vec("unlisted-code", "A rejected result with a code no list has yet, matching the pattern: valid (05 §6, D50).",
        result(v, at, "rejected", "NEW_CODE_FROM_LATER_VAULT"))
    for name, code in (("code-lowercase", "hand_mismatch"), ("code-41-chars", "X" * 41), ("code-leading-digit", "1ABC")):
        vec(name, f"code {code!r} is outside ^[A-Z][A-Z0-9_]{{0,39}}$.", result(v, at, "rejected", code), False)
    vec("ok-with-code", "status ok with a code.", result(d, at, code="HAND_MISMATCH", delete={"tombstoned": True}), False)
    vec("rejected-without-code", "status rejected with a null code.", result(v, at, "rejected"), False)
    vec("ok-verify-missing-threshold", "An ok verify without the threshold applied.",
        result(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4}), False)
    vec("pair-without-score", "A pairs entry without a score.",
        result(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4, "threshold": 0.5,
                                                            "pairs": [{"sample": 0}]}), False)
    vec("ok-enroll-without-enroll", "An ok enrol without its enroll object.", result(e, at, model_sha256=M1.model_sha256),
        False)


# --------------------------------------------------------------------------------------------
# scenarios


def pid_inputs() -> dict:
    return {"applications": [{
        "application_id": APP_A, "vault_id": VAULT_A, "status": "on", "vault_state": "active",
        "id_schemes": ["uk-1"], "transport_kids": [KID_A],
        "members": [{"user": user, "uaid": uaid, "state": "active"} for user, uaid in WORKERS.items()],
    }]}


def vault_inputs(models=(M1,)) -> dict:
    return {"vault": {
        "vault_id": VAULT_A,
        "transport_keys": [{"kid": KID_A, "key": TEST_KEY}],
        "applications": [{"application_id": APP_A, "id_schemes": ["uk-1"]}],
        "models": [m.registered() for m in models],
        "matchers": {"palm": {"enroll": [ENROL], "verify": [VERIFY]}},
    }}


def submit(at: str, user: str, a: Action, *, inbox_available=True) -> dict:
    s = {"user": user, "request": a.request()}
    if not inbox_available:
        s["inbox_available"] = False
    return {"at": at, "submit": s}


def deliver(at: str, message: dict) -> dict:
    return {"at": at, "deliver": message}


def tick(at: str) -> dict:
    return {"at": at, "tick": {}}


def accepted(step: int, a: Action, received_at: str) -> dict:
    return {"step": step, "http": 202, "code": None, "sends": [a.inbox(received_at)]}


def refused(step: int, http: int, code: str, sends=(), flagged=None) -> dict:
    out = {"step": step, "http": http, "code": code}
    if flagged is not None:
        out["flagged"] = flagged
    out["sends"] = list(sends)
    return out


def pid_flag(code, a: Action, at, submitter, related=None) -> dict:
    notice = flag(code, "unused", a, at, submitter, related)
    notice["flag_id"] = {"$type": "string"}  # minted by PersonalID
    return notice


def ok_enroll(a: Action, at: str) -> dict:
    record = a.record
    return action_result(a, at, model_sha256=record["model"]["model_sha256"],
                         enroll={"hand": record["hand"], "templates_stored": len(record["templates"])})


def ok_verify(a: Action, at: str, threshold: float) -> dict:
    return action_result(a, at, model_sha256=a.record["model"]["model_sha256"],
                         verify={"decision": {"$in": ["match", "no_match"]}, "score": {"$type": "number"},
                                 "threshold": threshold})


def ok_delete(a: Action, at: str) -> dict:
    return action_result(a, at, delete={"tombstoned": True})


def vault_expect(steps, *, entries=(), pending=(), flagged=()) -> dict:
    return {"steps": steps, "entries": list(entries), "pending": list(pending), "flagged": list(flagged)}


def out(step: int, *messages, ordered=False) -> dict:
    o = {"step": step, "outbox": list(messages)}
    if ordered:
        o["ordered"] = True
    return o


def entry(a: Action, state="active") -> dict:
    return {"vault_key": a.vault_key, "state": state}


def validation_loop() -> None:
    g = "validation-loop"
    t = [ts(minutes=i) for i in range(10)]

    e = make_action("loop/ownership-pass/enroll", "enroll")
    scenario("loop-ownership-pass", g, "worker-a enrols with action_id and vault_key embedding its own uaid: "
             "accepted, ledger row enqueued, the action sent to the inbox.",
             pid_inputs(), [submit(t[1], "worker-a", e)],
             {"personalid": {"steps": [accepted(0, e, t[1])], "ledger": [{"action_id": e.action_id, "state": "enqueued", "flags": []}]}})

    foreign = make_action("loop/not-owned/enroll", "enroll", uaid=UAID_A, vault_key=uk1(UAID_B, "loop/not-owned/key"))
    scenario("loop-ownership-fail-action-id", g, "worker-b submits an enrol whose action_id embeds worker-a's uaid: "
             "ID_NOT_OWNED, flagged, and a flag notice goes to the vault. No ledger row.",
             pid_inputs(), [submit(t[1], "worker-b", foreign)],
             {"personalid": {"steps": [refused(0, 403, "ID_NOT_OWNED", [pid_flag("ID_NOT_OWNED", foreign, t[1], UAID_B)], True)],
                             "ledger": []}})

    foreign_key = make_action("loop/not-owned-key/enroll", "enroll", uaid=UAID_B, vault_key=uk1(UAID_A, "loop/not-owned-key/key"))
    scenario("loop-ownership-fail-vault-key-on-enroll", g, "worker-b enrols with its own action_id but a vault key "
             "embedding worker-a's uaid. On enrol the vault key is being created, so it gets the ownership check: "
             "ID_NOT_OWNED, flagged.", pid_inputs(), [submit(t[1], "worker-b", foreign_key)],
             {"personalid": {"steps": [refused(0, 403, "ID_NOT_OWNED", [pid_flag("ID_NOT_OWNED", foreign_key, t[1], UAID_B)], True)],
                             "ledger": []}})

    e2 = make_action("loop/referenced/enroll", "enroll")
    v2 = make_action("loop/referenced/verify", "verify", uaid=UAID_B, vault_key=e2.vault_key)
    scenario("loop-verify-references-another-members-key", g, "worker-a enrols; worker-b verifies worker-a's vault "
             "key. A referenced vault key gets no ownership check (02 §2.13): both accepted, nothing flagged.",
             pid_inputs(), [submit(t[1], "worker-a", e2), submit(t[2], "worker-b", v2)],
             {"personalid": {"steps": [accepted(0, e2, t[1]), accepted(1, v2, t[2])],
                             "ledger": [{"action_id": e2.action_id, "state": "enqueued", "flags": []},
                                        {"action_id": v2.action_id, "state": "enqueued", "flags": []}]}})

    e3 = make_action("loop/across-roles/enroll", "enroll")
    reuse = make_action("loop/across-roles/verify", "verify", action_id=f"uk-1-{UAID_A}-{e3.vault_key[16:]}",
                        vault_key=e3.vault_key)
    scenario("loop-slug-reused-across-roles", g, "worker-a enrols, reserving both its action ID's slug and its vault "
             "key's. A verify whose action_id reuses the vault key's slug is an ID_COLLISION (D32): refused and "
             "flagged, and the earlier enrol carries on with the ID_COLLISION flag.",
             pid_inputs(), [submit(t[1], "worker-a", e3), submit(t[2], "worker-a", reuse)],
             {"personalid": {"steps": [accepted(0, e3, t[1]),
                                       refused(1, 409, "ID_COLLISION", [pid_flag("ID_COLLISION", reuse, t[2], UAID_A, e3.action_id)], True)],
                             "ledger": [{"action_id": e3.action_id, "state": "enqueued", "flags": ["ID_COLLISION"]}]}})

    e4 = make_action("loop/other-user/enroll", "enroll")
    scoop = make_action("loop/other-user/enroll-b", "enroll", uaid=UAID_B, action_id=f"uk-1-{UAID_B}-{e4.action_id[16:]}")
    scenario("loop-slug-reused-by-another-user", g, "worker-b enrols with an action_id whose UUID is worker-a's earlier "
             "action's, under its own uaid. Slugs are unique across users: ID_COLLISION, both flagged.",
             pid_inputs(), [submit(t[1], "worker-a", e4), submit(t[2], "worker-b", scoop)],
             {"personalid": {"steps": [accepted(0, e4, t[1]),
                                       refused(1, 409, "ID_COLLISION", [pid_flag("ID_COLLISION", scoop, t[2], UAID_B, e4.action_id)], True)],
                             "ledger": [{"action_id": e4.action_id, "state": "enqueued", "flags": ["ID_COLLISION"]}]}})

    e5 = make_action("loop/replay/enroll", "enroll")
    scenario("loop-replay-same-digest", g, "The same envelope submitted twice by the same member: a replay of an "
             "enqueued row is DUPLICATE (HTTP 200), with the original received_at, and nothing is re-sent.",
             pid_inputs(), [submit(t[1], "worker-a", e5), submit(t[3], "worker-a", e5)],
             {"personalid": {"steps": [accepted(0, e5, t[1]), refused(1, 200, "DUPLICATE")],
                             "ledger": [{"action_id": e5.action_id, "state": "enqueued", "flags": []}]}})

    e6 = make_action("loop/digest/enroll", "enroll")
    e6b = make_action("loop/digest/enroll-again", "enroll", action_id=e6.action_id, vault_key=e6.vault_key,
                      case_id=e6.case_id, created_at=ts(minutes=-4))
    assert e6.envelope.sha256 != e6b.envelope.sha256
    scenario("loop-replay-different-digest", g, "The same action_id resubmitted with a different envelope (another "
             "digest) is not a replay: ID_COLLISION, flagged. The notice names the earlier action, which has the same ID.",
             pid_inputs(), [submit(t[1], "worker-a", e6), submit(t[2], "worker-a", e6b)],
             {"personalid": {"steps": [accepted(0, e6, t[1]),
                                       refused(1, 409, "ID_COLLISION", [pid_flag("ID_COLLISION", e6b, t[2], UAID_A, e6.action_id)], True)],
                             "ledger": [{"action_id": e6.action_id, "state": "enqueued", "flags": ["ID_COLLISION"]}]}})

    e7 = make_action("loop/received/enroll", "enroll")
    scenario("loop-replay-of-received-row-is-resent", g, "The inbox send fails: VAULT_UNAVAILABLE (503), the row "
             "stays received. The phone's replay is re-sent with the original received_at and answered as new (202); "
             "the row becomes enqueued. A replay of a received row is never DUPLICATE (05 §1.3).",
             pid_inputs(), [submit(t[1], "worker-a", e7, inbox_available=False), submit(t[4], "worker-a", e7)],
             {"personalid": {"steps": [refused(0, 503, "VAULT_UNAVAILABLE"), accepted(1, e7, t[1])],
                             "ledger": [{"action_id": e7.action_id, "state": "enqueued", "flags": []}]}})

    e8 = make_action("loop/slug-only/enroll", "enroll")
    near = f"uk-1-{UAID_B}-{e8.vault_key[16:]}"
    v8 = make_action("loop/slug-only/verify", "verify", uaid=UAID_B, vault_key=near)
    expiry = ts(days=30, minutes=3)
    inputs = pid_inputs() | vault_inputs()
    scenario("loop-slug-only-match", g, "worker-a enrols vault key uk-1-<a>-U; worker-b verifies uk-1-<b>-U, the "
             "same UUID under another uaid. PersonalID does no lookup on referenced vault keys, so it accepts and "
             "flags nothing. The vault looks up the full ID only, finds no entry, parks the verify, never scores it "
             "against the enrol, and resolves it after 30 days as ENROLMENT_NOT_RECEIVED, unflagged (D32, D47 item 12).",
             inputs, [submit(t[1], "worker-a", e8), deliver(t[1], e8.inbox(t[1])),
                      submit(t[2], "worker-b", v8), deliver(t[2], v8.inbox(t[2])), tick(expiry)],
             {"personalid": {"steps": [accepted(0, e8, t[1]), accepted(2, v8, t[2])],
                             "ledger": [{"action_id": e8.action_id, "state": "enqueued", "flags": []},
                                        {"action_id": v8.action_id, "state": "enqueued", "flags": []}]},
              "vault": vault_expect([out(1, ok_enroll(e8, t[1])), out(3),
                                     out(4, action_result(v8, expiry, "rejected", "ENROLMENT_NOT_RECEIVED"))],
                                    entries=[entry(e8)])})


def out_of_order() -> None:
    g = "out-of-order"
    t = [ts(minutes=i) for i in range(60)]

    e = make_action("ooo/order/enroll", "enroll")
    v1 = make_action("ooo/order/verify-1", "verify", uaid=UAID_B, vault_key=e.vault_key)
    v2 = make_action("ooo/order/verify-2", "verify", uaid=UAID_B, vault_key=e.vault_key)
    scenario("ooo-verifies-scored-in-received-order", g, "Two verifies reach the vault before their enrolment, "
             "and in the opposite order to PersonalID's received_at. Both park. When the enrolment arrives it is "
             "stored, then the verifies are scored in received_at order: verify-1, then verify-2.",
             vault_inputs(), [deliver(t[30], v2.inbox(t[20])), deliver(t[31], v1.inbox(t[10])), deliver(t[40], e.inbox(t[40]))],
             {"vault": vault_expect([out(0), out(1), out(2, ok_enroll(e, t[40]), ok_verify(v1, t[40], 0.5),
                                                          ok_verify(v2, t[40], 0.5), ordered=True)],
                                    entries=[entry(e)])})

    v = make_action("ooo/expire/verify", "verify", vault_key=uk1(UAID_A, "ooo/expire/never-enrolled"))
    almost, after = ts(days=30, minutes=-1), ts(days=30, minutes=1)
    scenario("ooo-verify-expires", g, "A verify whose enrolment never arrives stays parked (pending) for 30 days "
             "from PersonalID's received_at, then resolves as ENROLMENT_NOT_RECEIVED with its samples discarded.",
             vault_inputs(), [deliver(t[0], v.inbox(t[0])), tick(almost), tick(after)],
             {"vault": vault_expect([out(0), out(1), out(2, action_result(v, after, "rejected", "ENROLMENT_NOT_RECEIVED"))])})

    key = uk1(UAID_A, "ooo/pre-tombstone/key")
    case = uuid4_of("ooo/pre-tombstone/case")
    ve = make_action("ooo/pre-tombstone/verify", "verify", uaid=UAID_B, vault_key=key)
    d = make_action("ooo/pre-tombstone/delete", "delete", uaid=UAID_B, vault_key=key, case_id=case)
    ve2 = make_action("ooo/pre-tombstone/verify-2", "verify", uaid=UAID_B, vault_key=key)
    late = make_action("ooo/pre-tombstone/enroll", "enroll", vault_key=key, case_id=case)
    scenario("ooo-delete-before-enrol-same-case", g, "A verify parks; a delete for the same key arrives before the "
             "enrolment and pre-tombstones the key (05 §7.3). The parked verify and a later verify get ENTRY_WITHDRAWN; "
             "the delete's result is the ordinary delete result. The late enrolment names the delete's case, so it is "
             "discarded as ENTRY_WITHDRAWN.",
             vault_inputs(), [deliver(t[1], ve.inbox(t[1])), deliver(t[2], d.inbox(t[2])),
                              deliver(t[3], ve2.inbox(t[3])), deliver(t[4], late.inbox(t[4]))],
             {"vault": vault_expect([out(0), out(1, ok_delete(d, t[2]), action_result(ve, t[2], "rejected", "ENTRY_WITHDRAWN")),
                                     out(2, action_result(ve2, t[3], "rejected", "ENTRY_WITHDRAWN")),
                                     out(3, action_result(late, t[4], "rejected", "ENTRY_WITHDRAWN"))],
                                    entries=[{"vault_key": key, "state": "pre_tombstoned"}])})

    key2 = uk1(UAID_A, "ooo/other-case/key")
    d2 = make_action("ooo/other-case/delete", "delete", uaid=UAID_B, vault_key=key2, case_id=uuid4_of("ooo/other-case/case-1"))
    late2 = make_action("ooo/other-case/enroll", "enroll", vault_key=key2, case_id=uuid4_of("ooo/other-case/case-2"))
    scenario("ooo-delete-before-enrol-other-case", g, "A delete pre-tombstones a key; the late enrolment names a "
             "different case: discarded as CASE_MISMATCH, flagged.",
             vault_inputs(), [deliver(t[1], d2.inbox(t[1])), deliver(t[2], late2.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_delete(d2, t[1])), out(1, action_result(late2, t[2], "rejected", "CASE_MISMATCH"))],
                                    entries=[{"vault_key": key2, "state": "pre_tombstoned"}],
                                    flagged=[{"action_id": late2.action_id, "code": "CASE_MISMATCH"}])})

    key3 = uk1(UAID_A, "ooo/admin/key")
    admin = command("delete_entry", {"vault_id": VAULT_A, "application_id": APP_A, "vault_key": key3,
                                     "reason": "consent_withdrawn"}, "ooo/admin", t[1])
    late3 = make_action("ooo/admin/enroll", "enroll", vault_key=key3)
    scenario("ooo-admin-delete-before-enrol", g, "An admin delete_entry for a key with no entry pre-tombstones it "
             "(pre_tombstoned: true). An admin pre-tombstone has no case, so the late enrolment is discarded as "
             "ENTRY_WITHDRAWN without a case check (D47 item 6).",
             vault_inputs(), [deliver(t[1], admin), deliver(t[2], late3.inbox(t[2]))],
             {"vault": vault_expect([out(0, command_result(admin, t[1], result={"tombstoned": True, "pre_tombstoned": True})),
                                     out(1, action_result(late3, t[2], "rejected", "ENTRY_WITHDRAWN"))],
                                    entries=[{"vault_key": key3, "state": "pre_tombstoned"}])})

    e4 = make_action("ooo/unregistered/enroll", "enroll")
    v4 = make_action("ooo/unregistered/verify", "verify", uaid=UAID_B, vault_key=e4.vault_key)
    reg = command("register_model", M1.register_args(), "ooo/unregistered/register", t[3])
    scenario("ooo-unregistered-model-waits-then-scored", g, "No model is registered. An enrolment is stored anyway; "
             "a verify naming the unregistered model waits. When register_model arrives, the vault checks it, "
             "answers with the default threshold it read, and scores the verify with that threshold (D50 A5).",
             vault_inputs(models=()), [deliver(t[1], e4.inbox(t[1])), deliver(t[2], v4.inbox(t[2])), deliver(t[3], reg)],
             {"vault": vault_expect([out(0, ok_enroll(e4, t[1])), out(1),
                                     out(2, command_result(reg, t[3], result={"model_sha256": M1.model_sha256,
                                                                              "default_threshold": M1.threshold}),
                                         ok_verify(v4, t[3], M1.threshold))],
                                    entries=[entry(e4)])})

    e5 = make_action("ooo/unregistered-expires/enroll", "enroll")
    v5 = make_action("ooo/unregistered-expires/verify", "verify", uaid=UAID_B, vault_key=e5.vault_key)
    later = ts(days=30, minutes=3)
    scenario("ooo-unregistered-model-expires", g, "A verify for a model the vault never registers waits like a parked "
             "verify, then resolves 30 days after PersonalID's received_at as MODEL_NOT_REGISTERED, samples discarded.",
             vault_inputs(models=()), [deliver(t[1], e5.inbox(t[1])), deliver(t[2], v5.inbox(t[2])), tick(later)],
             {"vault": vault_expect([out(0, ok_enroll(e5, t[1])), out(1),
                                     out(2, action_result(v5, later, "rejected", "MODEL_NOT_REGISTERED"))],
                                    entries=[entry(e5)])})


def vault_checks() -> None:
    g = "vault-checks"
    t = [ts(minutes=i) for i in range(30)]

    mismatch = make_action("vault/app-mismatch/enroll", "enroll", app=APP_B)
    scenario("vault-application-mismatch", g, "The envelope decrypts under vault A's transport key, but its header "
             "names an Application of another vault: APPLICATION_MISMATCH, flagged. The action belongs to the vault "
             "whose key decrypted it.",
             vault_inputs(), [deliver(t[1], mismatch.inbox(t[1]))],
             {"vault": vault_expect([out(0, action_result(mismatch, t[1], "rejected", "APPLICATION_MISMATCH"))],
                                    flagged=[{"action_id": mismatch.action_id, "code": "APPLICATION_MISMATCH"}])})

    odd = make_action("vault/enrol-strategy/enroll", "enroll",
                      record=enroll_record("vault/enrol-strategy/enroll", strategy="palm.enrol.experimental"))
    scenario("vault-enrol-strategy-not-accepted", g, "An enrol whose strategy the palm matcher doesn't accept: "
             "RECORD_INVALID (D50, review B1.7).",
             vault_inputs(), [deliver(t[1], odd.inbox(t[1]))],
             {"vault": vault_expect([out(0, action_result(odd, t[1], "rejected", "RECORD_INVALID"))])})

    e = make_action("vault/verify-strategy/enroll", "enroll")
    wrong = make_action("vault/verify-strategy/verify", "verify", vault_key=e.vault_key,
                        record=verify_record("vault/verify-strategy/verify", strategy=ENROL))
    scenario("vault-verify-strategy-not-accepted", g, "A verify that names the enrolment strategy as its own: the "
             "matcher accepts it only for enrolments, so RECORD_INVALID.",
             vault_inputs(), [deliver(t[1], e.inbox(t[1])), deliver(t[2], wrong.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_enroll(e, t[1])), out(1, action_result(wrong, t[2], "rejected", "RECORD_INVALID"))],
                                    entries=[entry(e)])})

    altered = M1.register_args(model_config=M1.model_config.replace('"default_threshold": 0.5', '"default_threshold": 0.1'))
    assert altered["model_config"] != M1.model_config
    bad_cfg = command("register_model", altered, "vault/register-config", t[1])
    scenario("vault-register-model-config-hash-mismatch", g, "register_model whose palm_model.json text doesn't hash "
             "to its model_config role (the default threshold was edited in transit): rejected, MODEL_INVALID. "
             "PersonalID can't supply a false default.",
             vault_inputs(models=()), [deliver(t[1], bad_cfg)],
             {"vault": vault_expect([out(0, command_result(bad_cfg, t[1], "rejected", "MODEL_INVALID"))])})

    bad_sum = command("register_model", M1.register_args(model_sha256=M2.model_sha256), "vault/register-sum", t[1])
    scenario("vault-register-model-sha256-mismatch", g, "register_model whose file hashes don't give its "
             "model_sha256: rejected, MODEL_INVALID.",
             vault_inputs(models=()), [deliver(t[1], bad_sum)],
             {"vault": vault_expect([out(0, command_result(bad_sum, t[1], "rejected", "MODEL_INVALID"))])})

    first = command("register_model", M1.register_args(), "vault/register-twice-1", t[1])
    second = command("register_model", M1.register_args(), "vault/register-twice-2", t[2])
    ok_reg = {"model_sha256": M1.model_sha256, "default_threshold": M1.threshold}
    scenario("vault-register-model-idempotent", g, "The same model registered twice, by two commands: idempotent per "
             "vault and model_sha256, so both are ok with the same result.",
             vault_inputs(models=()), [deliver(t[1], first), deliver(t[2], second)],
             {"vault": vault_expect([out(0, command_result(first, t[1], result=ok_reg)),
                                     out(1, command_result(second, t[2], result=ok_reg))])})

    base = make_action("vault/tampered/enroll", "enroll")
    header = dict(base.envelope.header, vault_key=uk1(UAID_A, "vault/tampered/other-key"))
    p = parts(base.envelope)
    compact = ".".join([b64u(compact_json(header).encode())] + p[1:])
    tampered = dataclasses.replace(base, vault_key=header["vault_key"], header=header,
                                   envelope=Envelope(compact, p[0], b"", b"", b"", b""))
    scenario("vault-decrypt-failed", g, "An envelope whose header was changed after sealing passes every header "
             "check, but its AES-GCM tag fails: DECRYPT_FAILED, flagged. The result echoes the header as received.",
             vault_inputs(), [deliver(t[1], tampered.inbox(t[1]))],
             {"vault": vault_expect([out(0, action_result(tampered, t[1], "rejected", "DECRYPT_FAILED"))],
                                    flagged=[{"action_id": tampered.action_id, "code": "DECRYPT_FAILED"}])})

    extra = make_action("vault/recheck/enroll", "enroll", edit_header=lambda h: h.update(note="x"))
    scenario("vault-recheck-envelope-malformed", g, "An envelope with an unlisted header parameter reaches the vault "
             "(PersonalID should have refused it). The vault's own re-check: ENVELOPE_MALFORMED.",
             vault_inputs(), [deliver(t[1], extra.inbox(t[1]))],
             {"vault": vault_expect([out(0, action_result(extra, t[1], "rejected", "ENVELOPE_MALFORMED"))])})

    claimed = make_action("vault/not-owned/enroll", "enroll")
    scenario("vault-recheck-id-not-owned", g, "The inbox message names worker-b as submitter, but the action_id embeds "
             "worker-a's uaid. The vault re-runs the loop: ID_NOT_OWNED, flagged.",
             vault_inputs(), [deliver(t[1], claimed.inbox(t[1], submitter_uaid=UAID_B))],
             {"vault": vault_expect([out(0, action_result(claimed, t[1], "rejected", "ID_NOT_OWNED"))],
                                    flagged=[{"action_id": claimed.action_id, "code": "ID_NOT_OWNED"}])})

    twice = make_action("vault/dedup/enroll", "enroll")
    scenario("vault-dedup-by-action-id", g, "The same inbox action delivered twice (a re-send of a received row, or "
             "an SQS redelivery): the vault dedups by action ID and emits one result.",
             vault_inputs(), [deliver(t[1], twice.inbox(t[1])), deliver(t[2], twice.inbox(t[1]))],
             {"vault": vault_expect([out(0, ok_enroll(twice, t[1])), out(1)], entries=[entry(twice)])})

    e1 = make_action("vault/key-exists/enroll-1", "enroll")
    e2 = make_action("vault/key-exists/enroll-2", "enroll", vault_key=e1.vault_key)
    scenario("vault-vault-key-exists", g, "Two enrolments for one vault key under different action IDs (slug "
             "uniqueness should have stopped the second): VAULT_KEY_EXISTS, flagged.",
             vault_inputs(), [deliver(t[1], e1.inbox(t[1])), deliver(t[2], e2.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_enroll(e1, t[1])), out(1, action_result(e2, t[2], "rejected", "VAULT_KEY_EXISTS"))],
                                    entries=[entry(e1)], flagged=[{"action_id": e2.action_id, "code": "VAULT_KEY_EXISTS"}])})

    em = make_action("vault/model-mismatch/enroll", "enroll")
    vm = make_action("vault/model-mismatch/verify", "verify", uaid=UAID_B, vault_key=em.vault_key,
                     record=verify_record("vault/model-mismatch/verify", model_sha256=M2.model_sha256))
    scenario("vault-model-mismatch", g, "Both models are registered; the entry was enrolled under one and the verify "
             "names the other: MODEL_MISMATCH. Re-enrolment is needed (D11).",
             vault_inputs(models=(M1, M2)), [deliver(t[1], em.inbox(t[1])), deliver(t[2], vm.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_enroll(em, t[1])), out(1, action_result(vm, t[2], "rejected", "MODEL_MISMATCH"))],
                                    entries=[entry(em)])})

    ed = make_action("vault/withdrawn/enroll", "enroll")
    dd = make_action("vault/withdrawn/delete", "delete", uaid=UAID_B, vault_key=ed.vault_key, case_id=ed.case_id)
    vd = make_action("vault/withdrawn/verify", "verify", uaid=UAID_B, vault_key=ed.vault_key)
    scenario("vault-verify-after-delete", g, "An entry is deleted (soft delete: out of matching at once, a tombstone); "
             "a later verify gets ENTRY_WITHDRAWN, its samples discarded unscored.",
             vault_inputs(), [deliver(t[1], ed.inbox(t[1])), deliver(t[2], dd.inbox(t[2])), deliver(t[3], vd.inbox(t[3]))],
             {"vault": vault_expect([out(0, ok_enroll(ed, t[1])), out(1, ok_delete(dd, t[2])),
                                     out(2, action_result(vd, t[3], "rejected", "ENTRY_WITHDRAWN"))],
                                    entries=[entry(ed, "tombstoned")])})

    ec = make_action("vault/case/enroll", "enroll")
    dc = make_action("vault/case/delete", "delete", uaid=UAID_B, vault_key=ec.vault_key, case_id=uuid4_of("vault/case/other"))
    scenario("vault-delete-case-mismatch", g, "A device delete naming a different case from the enrolment: "
             "CASE_MISMATCH, flagged, and the entry stays in matching. A guard against mistakes (D36).",
             vault_inputs(), [deliver(t[1], ec.inbox(t[1])), deliver(t[2], dc.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_enroll(ec, t[1])), out(1, action_result(dc, t[2], "rejected", "CASE_MISMATCH"))],
                                    entries=[entry(ec)], flagged=[{"action_id": dc.action_id, "code": "CASE_MISMATCH"}])})

    retire = command("retire_transport_key", {"vault_id": VAULT_A, "kid": KID_A, "retired_at": t[10]}, "vault/retire", t[10])
    before = make_action("vault/retire/before", "enroll")
    after = make_action("vault/retire/after", "enroll")
    published = {"ver": 1, "type": "transport_key_published", "vault_id": VAULT_A, "kid": KID_A2, "alg": "RSA-OAEP-256",
                 "public_key": {"$type": "string"}, "signature": None, "published_at": t[10],
                 "command_id": retire["command_id"]}
    scenario("vault-key-retired", g, "After a compromise, t1 is retired as of PersonalID's retired_at, and the vault "
             "publishes t2. An action PersonalID received before retired_at is processed normally, however late it "
             "arrives; one received at or after it is KEY_RETIRED (D35).",
             vault_inputs(), [deliver(t[10], retire), deliver(t[11], before.inbox(t[5])), deliver(t[12], after.inbox(t[12]))],
             {"vault": vault_expect([out(0, published, command_result(retire, t[10], result={"retired_kid": KID_A, "new_kid": KID_A2})),
                                     out(1, ok_enroll(before, t[11])),
                                     out(2, action_result(after, t[12], "rejected", "KEY_RETIRED"))],
                                    entries=[entry(before)])})

    noticed = make_action("vault/flag/enroll", "enroll", uaid=UAID_B)
    notice = flag("ID_COLLISION", "vault/flag", noticed, t[1], UAID_B, related=uk1(UAID_A, "vault/flag/earlier"))
    scenario("vault-flag-notice-recorded", g, "A flag notice from PersonalID changes no entry and gets no reply; the "
             "vault records it for V3's report.",
             vault_inputs(), [deliver(t[1], notice)],
             {"vault": vault_expect([out(0)], flagged=[{"action_id": noticed.action_id, "code": "ID_COLLISION"}])})


def results_shape() -> None:
    g = "results-shape"
    t = [ts(minutes=i) for i in range(10)]
    e = make_action("shape/left/enroll", "enroll")
    v = make_action("shape/left/verify", "verify", uaid=UAID_B, vault_key=e.vault_key)
    scenario("results-left-entry-left-samples", g, "A left-hand entry, then a verify of left samples. The enrol result "
             "reports its hand and templates stored; the verify result has decision, score, the threshold applied "
             "(the registered model's default, 0.5) and model_sha256. Any pairs each carry a score. How the matcher "
             "reaches the score and decision is V2's, not checked here (D48).",
             vault_inputs(), [deliver(t[1], e.inbox(t[1])), deliver(t[2], v.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_enroll(e, t[1])), out(1, ok_verify(v, t[2], M1.threshold))],
                                    entries=[entry(e)])})
    e2 = make_action("shape/right/enroll", "enroll")
    v2 = make_action("shape/right/verify", "verify", uaid=UAID_B, vault_key=e2.vault_key,
                     record=verify_record("shape/right/verify", hands=("right", "right")))
    scenario("results-left-entry-right-samples", g, "A left-hand entry, then a verify of right samples only: "
             "HAND_MISMATCH, samples discarded unscored.",
             vault_inputs(), [deliver(t[1], e2.inbox(t[1])), deliver(t[2], v2.inbox(t[2]))],
             {"vault": vault_expect([out(0, ok_enroll(e2, t[1])), out(1, action_result(v2, t[2], "rejected", "HAND_MISMATCH"))],
                                    entries=[entry(e2)])})


# --------------------------------------------------------------------------------------------
# Output


def test_keys_doc() -> dict:
    key = FROZEN.private_key
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return {
        "warning": "TEST ONLY. This RSA-3072 key pair is published with the test vectors so that every "
                   "implementation can open them. It protects nothing. Never use it, or anything sealed to it, "
                   "outside tests.",
        "keys": {TEST_KEY: {
            "type": "RSA-3072",
            "unwrap": "RSAES-OAEP with a SHA-256 digest, MGF1-SHA-256 and an empty label: KMS RSAES_OAEP_SHA_256 (05 §2).",
            "public_key_spki": b64u(FROZEN.public_spki),
            "private_key_pkcs8": b64u(pkcs8),
        }},
    }


def dump(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=True) + "\n"


def render() -> dict[str, str]:
    for build in (ids, envelopes, header_rules, records, metadata, manifests, configs, messages, results,
                  validation_loop, out_of_order, vault_checks, results_shape):
        build()
    files, index = {}, []
    for v in OUT:
        path = f"{v['kind']}/{v['group']}/{v['id']}.json"
        if path in files:
            raise ValueError(f"duplicate vector id {v['id']}")
        files[path] = dump(v)
        index.append({"id": v["id"], "kind": v["kind"], "group": v["group"], "parties": list(v["expect"]), "path": path})
    index.sort(key=lambda e: (e["kind"], e["group"], e["id"]))
    files["index.json"] = dump({
        "description": "Every test vector, with its kind and parties. Generated by tools/generate_vectors.py.",
        "count": len(index), "vectors": index,
    })
    files["test-keys.json"] = dump(test_keys_doc())
    return files


def main() -> int:
    global FROZEN
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare with vectors/ instead of writing")
    mode.add_argument("--freeze", action="store_true", help="create missing frozen values, drop unused ones")
    args = ap.parse_args()

    FROZEN = Frozen(freeze=args.freeze)
    files = render()
    existing = {str(p.relative_to(VECTORS)): p for p in VECTORS.rglob("*.json")} if VECTORS.exists() else {}

    if args.check:
        stale = sorted(set(existing) - set(files))
        changed = sorted(p for p, text in files.items() if p not in existing or existing[p].read_text("utf-8") != text)
        for p in stale:
            print(f"not generated: vectors/{p}")
        for p in changed:
            print(f"differs: vectors/{p}")
        return 1 if stale or changed else 0

    if args.freeze:
        FROZEN.save()
    for p in set(existing) - set(files):
        existing[p].unlink()
    for p, text in files.items():
        target = VECTORS / p
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.read_text("utf-8") != text:
            target.write_text(text, "utf-8")
    for d in sorted((p for p in VECTORS.rglob("*") if p.is_dir()), reverse=True):
        if not any(d.iterdir()):
            d.rmdir()
    print(f"wrote {len(OUT)} vectors to {VECTORS.relative_to(REPO)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
