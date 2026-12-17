#!/usr/bin/env python3
"""Generate the identity-protocols test vectors (05 §10) into vectors/.

Everything is synthetic: the key pair, the model bundles, every template and sample. Every CEK, IV,
UUID, case ID and vector value is derived from a label, so the script is deterministic. Two kinds
of value can't be recomputed, so they are frozen in tools/frozen.json:
  - the test-only RSA-3072 key pair;
  - each envelope's encrypted content key, since RSA-OAEP is randomised.

Envelopes are pinned, not just reproducible: frozen.json also records each envelope's
envelope_sha256, and any run fails if an envelope's bytes would change. Only an explicit
--refreeze LABEL (or --new-test-key, for every envelope) changes a frozen value.

  uv run python tools/generate_vectors.py                  # rewrite vectors/
  uv run python tools/generate_vectors.py --check          # exit 1 if vectors/ or frozen.json is stale
  uv run python tools/generate_vectors.py --freeze         # freeze new envelopes, drop unused ones
  uv run python tools/generate_vectors.py --refreeze LABEL [LABEL ...]  # re-pin these envelopes
  uv run python tools/generate_vectors.py --new-test-key   # a new test key, so every envelope changes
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
FORMAT_VERSION = 1  # the vector file shape; vectors/README.md


def constant(name: str) -> dict:
    return json.loads((REPO / "constants" / f"{name}.json").read_text("utf-8"))


STRATEGIES = constant("strategies")["builtin"]
ENROL = STRATEGIES["palm"]["enroll"]
VERIFY = STRATEGIES["palm"]["verify"]
LIMITS = {k: v["value"] for k, v in constant("limits").items() if isinstance(v, dict)}
SUBMISSION = {c["code"]: c for c in constant("codes")["submission"]["codes"]}
ACCEPTED_HTTP = 202  # 07 §3.3: a new submission, or a replay of a received row

MAX_ENVELOPE = LIMITS["envelope_max_chars"]
MAX_METADATA = LIMITS["metadata_max_bytes"]
MAX_ITEMS = LIMITS["templates_max"]
PARK = timedelta(days=LIMITS["park_days"])
TEST_KEY = "test-transport"
DIM = 512
MODEL_ROLES = tuple(constant("model")["model_roles"])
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
    return uk1_from(uaid, uuid4_of(label))


def uk1_from(uaid: str, uuid_: str) -> str:
    return f"uk-1-{uaid}-{uuid_}"


def uk1_parts(id_: str) -> tuple[str, str]:
    """(uaid, uuid) of a well-formed uk-1 ID."""
    scheme, uaid, uuid_ = id_[:4], id_[5:15], id_[16:]
    assert scheme == "uk-1" and id_ == uk1_from(uaid, uuid_), id_
    return uaid, uuid_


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


class FrozenError(Exception):
    pass


class Frozen:
    """The frozen values, and the rules for changing them.

    Normal and --check runs change nothing: a frozen envelope whose bytes would differ, or one with no
    frozen values, is an error. --freeze only adds envelopes that have none and drops unused ones.
    --refreeze LABEL re-encrypts and re-pins those labels; --new-test-key does that for every label."""

    def __init__(self, *, freeze: bool = False, refreeze: set[str] = frozenset(), new_test_key: bool = False):
        self.freeze, self.refreeze, self.new_test_key = freeze, set(refreeze), new_test_key
        self.data = json.loads(FROZEN_PATH.read_text("utf-8")) if FROZEN_PATH.exists() else {}
        self.data.setdefault("encrypted_keys", {})
        self.used: set[str] = set()
        self.problems: list[str] = []
        if new_test_key:
            self.data["test_key"] = {"private_key_pkcs8": b64u(_new_private_key())}
        elif "test_key" not in self.data:
            raise FrozenError("tools/frozen.json has no test key; make one only with --new-test-key")
        self.private_key = serialization.load_der_private_key(b64d(self.data["test_key"]["private_key_pkcs8"]), None)
        self.public_spki = self.private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    @property
    def writes(self) -> bool:
        return self.freeze or bool(self.refreeze) or self.new_test_key

    def _may_replace(self, label: str) -> bool:
        return self.new_test_key or label in self.refreeze

    def encrypted_key(self, label: str, cek: bytes, alg: str) -> bytes:
        if label in self.used:
            raise ValueError(f"envelope label {label!r} used twice; each envelope needs its own CEK")
        self.used.add(label)
        entry = self.data["encrypted_keys"].get(label)
        if entry is not None and entry["alg"] == alg and entry["cek_sha256"] == sha256_hex(cek) \
                and not self._may_replace(label):
            return b64d(entry["encrypted_key"])
        if entry is None and not self.freeze and not self._may_replace(label):
            self.problems.append(f"{label}: a new envelope; run --freeze to freeze it")
        elif entry is not None and not self._may_replace(label):
            self.problems.append(f"{label}: its CEK or algorithm changed; run --refreeze {label} if that is meant")
        ek = self.private_key.public_key().encrypt(cek, OAEP[alg])
        self.data["encrypted_keys"][label] = {"alg": alg, "cek_sha256": sha256_hex(cek), "encrypted_key": b64u(ek)}
        return ek

    def pin(self, label: str, envelope_sha256: str) -> None:
        entry = self.data["encrypted_keys"][label]
        pinned = entry.get("envelope_sha256")
        if pinned == envelope_sha256:
            return
        if pinned is not None and not self._may_replace(label):
            self.problems.append(f"{label}: its envelope would change; run --refreeze {label} if that is meant")
        elif pinned is None and not (self.freeze or self._may_replace(label)):
            self.problems.append(f"{label}: no pinned envelope_sha256; run --freeze")
        entry["envelope_sha256"] = envelope_sha256

    def finish(self) -> None:
        unused = sorted(set(self.data["encrypted_keys"]) - self.used)
        unknown = sorted(self.refreeze - self.used)
        if unknown:
            self.problems.append(f"--refreeze names labels no envelope uses: {', '.join(unknown)}")
        if unused and not self.writes:
            self.problems.append(f"frozen values no envelope uses (run --freeze to drop them): {', '.join(unused)}")
        if self.problems:
            raise FrozenError("\n".join(self.problems))

    def save(self) -> None:
        keys = self.data["encrypted_keys"]
        self.data = {
            "warning": "TEST ONLY. The generator's frozen inputs: the test transport key pair (also published in "
                       "vectors/test-keys.json), and each envelope's encrypted content key and pinned "
                       "envelope_sha256. They protect nothing.",
            "test_key": self.data["test_key"],
            "encrypted_keys": {k: keys[k] for k in sorted(keys) if k in self.used},
        }
        FROZEN_PATH.write_text(json.dumps(self.data, indent=2) + "\n", "utf-8")


def _new_private_key() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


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
    config_text: str | None = None  # a palm_model.json other than palm_model_config()'s

    def __post_init__(self):
        weights = b"IDENTITY-PROTOCOLS SYNTHETIC TEST WEIGHTS. NOT A MODEL.\n" * 8
        landmarker = b"IDENTITY-PROTOCOLS SYNTHETIC TEST LANDMARKER. NOT A MODEL.\n" * 4
        self.model_config = self.config_text or palm_model_config(self.threshold, self.version)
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
        return {"model_sha256": self.model_sha256, "default_threshold": self.threshold, "embedding_dim": DIM,
                "model_config": self.model_config}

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


def model_block(model_sha256: str, dim: int = DIM) -> dict:
    return {"model_sha256": model_sha256, "embedding_dim": dim, "encoding": "f32le"}


def enroll_record(label: str, *, hand="left", strategy=ENROL, model_sha256=M1.model_sha256, n=5, dim=DIM) -> dict:
    templates = []
    for i in range(n):
        rotation, scale = POSES[i % len(POSES)]
        templates.append({"pose": {"rotation": rotation, "scale": scale},
                          "vector": embedding(f"{label}/t{i}", dim=dim)})
    return {
        "ver": 1, "modality": "palm", "hand": hand, "strategy": strategy,
        "model": model_block(model_sha256, dim), "templates": templates,
    }


def verify_record(label: str, *, hands=("left", "left"), strategy=VERIFY, model_sha256=M1.model_sha256,
                  dim=DIM) -> dict:
    samples = [{"hand": hand, "vector": embedding(f"{label}/s{i}", dim=dim)} for i, hand in enumerate(hands)]
    return {"ver": 1, "modality": "palm", "strategy": strategy, "model": model_block(model_sha256, dim),
            "samples": samples}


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
    """A compact JWE. The protected header is read from `compact`, so the two can't disagree. The seal
    inputs are kept for the seal vectors; an envelope edited after sealing has none."""

    compact: str
    cek: bytes | None = None
    iv: bytes | None = None
    encrypted_key: bytes | None = None
    plaintext: bytes | None = None

    @property
    def protected(self) -> str:
        return self.compact.split(".")[0]

    @property
    def sha256(self) -> str:
        return sha256_hex(self.compact.encode("ascii"))

    @property
    def header(self) -> dict:
        return json.loads(b64d(self.protected))

    def with_header(self, header: dict | str) -> Envelope:
        """The same envelope with its protected header replaced after sealing (so its tag no longer
        holds)."""
        text = header if isinstance(header, str) else compact_json(header)
        return Envelope(".".join([b64u(text.encode("utf-8"))] + self.compact.split(".")[1:]))


def assemble(protected: str, ek: bytes, iv: bytes, ct: bytes, tag: bytes) -> str:
    return ".".join((protected, b64u(ek), b64u(iv), b64u(ct), b64u(tag)))


def seal(label: str, header: dict | str, plaintext: bytes, *, alg: str = "RSA-OAEP-256", cek_len: int = 32,
         iv_len: int = 12) -> Envelope:
    """JWE compact serialization, RSA-OAEP-256 + A256GCM; AAD is the protected header's base64url ASCII.
    cek_len and iv_len differ from 32 and 12 only in vectors about the wrong lengths."""
    header_text = header if isinstance(header, str) else compact_json(header)
    protected = b64u(header_text.encode("utf-8"))
    cek, iv = derive("cek", label, cek_len), derive("iv", label, iv_len)
    ek = FROZEN.encrypted_key(label, cek, alg)
    sealed = AESGCM(cek).encrypt(iv, plaintext, protected.encode("ascii"))
    envelope = Envelope(assemble(protected, ek, iv, sealed[:-16], sealed[-16:]), cek, iv, ek, plaintext)
    FROZEN.pin(label, envelope.sha256)
    return envelope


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
                metadata_text=None, seal_options=None) -> Action:
    action_id = action_id or uk1(uaid, f"{label}/action")
    vault_key = vault_key or uk1(uaid, f"{label}/vault-key")
    case_id = case_id or uuid4_of(f"{label}/case")
    if record is None:
        if type_ == "enroll":
            record = enroll_record(label)
        elif type_ == "verify":
            record = verify_record(label)
        elif type_ == "delete":
            record = delete_record()
        else:
            raise ValueError(f"unknown action type {type_!r}")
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
    envelope = seal(label, header, compact_json(record).encode("utf-8"), **(seal_options or {}))
    return Action(label, type_, uaid, action_id, vault_key, case_id, header, record, metadata_text, envelope)


def with_header(action: Action, **changes) -> Action:
    """The action with header fields changed after sealing: the header no longer matches the tag."""
    header = dict(action.header, **changes)
    return dataclasses.replace(action, header=header, vault_key=header["vault_key"],
                               envelope=action.envelope.with_header(header))


# --------------------------------------------------------------------------------------------
# Vector collection

OUT: list[dict] = []


def pure(id_: str, group: str, description: str, inputs: dict, library: dict) -> None:
    OUT.append({"id": id_, "kind": "pure", "group": group, "description": description, "inputs": inputs,
                "expect": {"library": library}})


def scenario(id_: str, group: str, description: str, inputs: dict, steps: list, expect: dict,
             requires: dict[str, list[str]]) -> None:
    assert set(requires) == set(expect), (id_, "requires must name exactly the parties in expect")
    OUT.append({"id": id_, "kind": "scenario", "group": group, "description": description, "requires": requires,
                "inputs": inputs, "clock": CLOCK, "steps": steps, "expect": expect})


def fail(code: str, **extra) -> dict:
    return {"ok": False, "code": code, **extra}


# --------------------------------------------------------------------------------------------
# pure: IDs (05 §1.2-§1.3 steps 1-3)

VALID_ID = "uk-1-k3f9q2abcd-1b4e28ba-2fa1-41d2-883f-0016d3cca427"  # 05 §1.2's example


def ids() -> None:
    def vec(name, description, id_, expect, schemes=("uk-1",)):
        pure(f"ids-{name}", "ids", description, {"operation": "parse_id", "id": id_, "id_schemes": list(schemes)}, expect)

    def ok(id_):
        uaid, slug = uk1_parts(id_)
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
# pure: envelopes and header rules (05 §2; 07 §3.3 steps 5, 6 and 10)


def parse_header_vector(id_, group, description, env_or_compact, expect):
    compact = env_or_compact if isinstance(env_or_compact, str) else env_or_compact.compact
    pure(id_, group, description, {"operation": "parse_header", "envelope": compact}, expect)


def ok_header(env: Envelope) -> dict:
    return {"ok": True, "header": env.header}


def replace_once(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, (old, text[:80])
    return text.replace(old, new)


B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def nested(depth: int) -> str:
    """`depth` empty arrays, one inside the next."""
    return "[" * depth + "]" * depth


def envelopes() -> None:
    g = "envelope"
    enroll = make_action("envelope/enroll", "enroll")
    verify = make_action("envelope/verify", "verify", vault_key=enroll.vault_key)
    delete = make_action("envelope/delete", "delete", vault_key=enroll.vault_key, case_id=enroll.case_id)
    for a, what in ((enroll, "an enrol of 5 templates"), (verify, "a verify of 2 samples"), (delete, "a delete")):
        pure(f"envelope-{a.type}-opens", g,
             f"The frozen envelope of {what} opens with the test key: the header passes parse_header, the "
             "content key unwraps with RSA-OAEP-256 (SHA-256, MGF1-SHA-256, empty label), and AES-256-GCM "
             "decrypts with the protected header's base64url ASCII as AAD.",
             {"operation": "open", "envelope": a.envelope.compact, "key": TEST_KEY},
             {"ok": True, "header": a.envelope.header, "plaintext": a.envelope.plaintext.decode("utf-8")})
    for a in (enroll, delete):
        env = a.envelope
        pure(f"envelope-{a.type}-seals", g,
             "Given the protected header, plaintext, CEK, IV and frozen encrypted key, sealing is deterministic. "
             f"Reproduces envelope-{a.type}-opens's envelope. This pins AES-GCM and the compact form only: each "
             "library's production seal, with a random CEK and IV, is covered by opening its output.",
             {"operation": "seal", "protected": env.protected, "plaintext": env.plaintext.decode("utf-8"),
              "cek": b64u(env.cek), "iv": b64u(env.iv), "encrypted_key": b64u(env.encrypted_key)},
             {"ok": True, "envelope": env.compact})

    # Tampering: the header is bound as AAD (SP1 finding 3).
    tampered = enroll.envelope.with_header(dict(enroll.envelope.header, vault_key=uk1(UAID_A, "envelope/tampered-key")))
    pure("envelope-tampered-header", g,
         "envelope-enroll-opens with its header's vault_key changed and nothing else. The header still passes "
         "parse_header, but the AES-GCM tag fails: DECRYPT_FAILED.",
         {"operation": "open", "envelope": tampered.compact, "key": TEST_KEY}, fail("DECRYPT_FAILED"))
    p = parts(enroll.envelope)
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

    # Lengths a permissive AES-GCM would accept (05 §2: A256GCM, a 96-bit IV, a 128-bit tag).
    for name, options, what in (("cek-16-bytes", {"cek_len": 16}, "a 16-byte content key, so AES-128 under an A256GCM header"),
                                ("iv-8-bytes", {"iv_len": 8}, "an 8-byte IV; A256GCM's is 12 bytes")):
        env = make_action(f"envelope/{name}", "enroll", seal_options=options).envelope
        pure(f"envelope-{name}", g, f"An otherwise sound envelope sealed with {what}. Some AES-GCM libraries "
             "accept it, so the length is checked: DECRYPT_FAILED.",
             {"operation": "open", "envelope": env.compact, "key": TEST_KEY}, fail("DECRYPT_FAILED"))
    short_tag = ".".join(p[:4] + [b64u(b64d(p[4])[:12])])
    pure("envelope-tag-12-bytes", g, "envelope-enroll-opens with its tag cut to 12 bytes; A256GCM's is 16: "
         "DECRYPT_FAILED.", {"operation": "open", "envelope": short_tag, "key": TEST_KEY}, fail("DECRYPT_FAILED"))
    last = p[4][-1]
    noncanonical = ".".join(p[:4] + [p[4][:-1] + B64_ALPHABET[B64_ALPHABET.index(last) ^ 1]])
    parse_header_vector("envelope-noncanonical-base64url", g, "envelope-enroll-opens with the tag's last character "
                        "changed in its unused pad bits only. A lenient decoder reads the same bytes, so one envelope "
                        "would have two digests; base64url must be canonical: ENVELOPE_MALFORMED.",
                        noncanonical, fail("ENVELOPE_MALFORMED"))

    def variant(name, description, edit, code=None):
        """One enrol envelope with its header edited before sealing."""
        env = make_action(f"envelope/{name}", "enroll", edit_header=edit).envelope
        parse_header_vector(f"envelope-{name}", g, description, env, fail(code) if code else ok_header(env))

    def raw_variant(name, description, header_text, code):
        """An envelope sealed under the raw header text given."""
        env = seal(f"envelope/{name}", header_text, b'{"ver":1,"reason":"error"}')
        parse_header_vector(f"envelope-{name}", g, description, env, fail(code))

    for param, value in (("crit", ["type"]), ("zip", "DEF"), ("jku", "https://example.com/jwks"),
                         ("jwk", {"kty": "RSA"}), ("x5u", "https://example.com/x5u"), ("x5c", ["AA"])):
        variant(f"header-{param}", f"The header carries '{param}', which would change how the envelope is opened "
                f"or which key opens it: ENVELOPE_MALFORMED.", lambda h, p=param, v=value: h.update({p: v}),
                "ENVELOPE_MALFORMED")
    variant("header-unlisted-parameter", "The header carries an unlisted parameter, 'note': ENVELOPE_MALFORMED.",
            lambda h: h.update(note="x"), "ENVELOPE_MALFORMED")
    base = compact_json(make_action("envelope/dup-base", "enroll").header)
    raw_variant("header-duplicate-key", "The header names 'vault_key' twice; two parsers could read different "
                "values: ENVELOPE_MALFORMED.",
                replace_once(base, '"attachments":[]', f'"vault_key":"{uk1(UAID_A, "envelope/dup")}","attachments":[]'),
                "ENVELOPE_MALFORMED")
    raw_variant("header-duplicate-key-in-context", "'case_id' appears twice inside 'context'. Duplicates are refused "
                "at any level: ENVELOPE_MALFORMED.",
                replace_once(base, '"context":{', '"context":{"case_id":"other-case",'), "ENVELOPE_MALFORMED")
    raw_variant("header-nan", "'ver' is the token NaN, which isn't JSON: ENVELOPE_MALFORMED.",
                replace_once(base, '"ver":1,', '"ver":NaN,'), "ENVELOPE_MALFORMED")
    variant("attachments-not-empty", "'attachments' isn't [] in version 1: ATTACHMENTS_NOT_SUPPORTED.",
            lambda h: h.update(attachments=[{"type": "image"}]), "ATTACHMENTS_NOT_SUPPORTED")
    variant("version-2", "'ver' is 2: UNSUPPORTED_VERSION.", lambda h: h.update(ver=2), "UNSUPPORTED_VERSION")
    variant("version-float", "'ver' is written 1.0, which isn't the integer token 1: UNSUPPORTED_VERSION (P).",
            lambda h: h.update(ver=1.0), "UNSUPPORTED_VERSION")
    variant("version-string", "'ver' is the string \"1\": UNSUPPORTED_VERSION (P).",
            lambda h: h.update(ver="1"), "UNSUPPORTED_VERSION")
    variant("unknown-type", "'type' is 'reenroll': UNSUPPORTED_TYPE. The header also has an enrol's consent_ref, "
            "which no later stage gets to judge.", lambda h: h.update(type="reenroll"), "UNSUPPORTED_TYPE")
    variant("missing-kid", "A required parameter, 'kid', is missing: ENVELOPE_MALFORMED.",
            lambda h: h.pop("kid"), "ENVELOPE_MALFORMED")
    variant("kid-malformed", "'kid' isn't '<vault_id>:t<n>': ENVELOPE_MALFORMED, before any key lookup (P).",
            lambda h: h.update(kid="alias/other-key"), "ENVELOPE_MALFORMED")
    variant("kid-at-rest", "'kid' names an at-rest key (':r1'); envelopes use transport keys: ENVELOPE_MALFORMED (P).",
            lambda h: h.update(kid=f"{VAULT_A}:r1"), "ENVELOPE_MALFORMED")
    variant("application-id-malformed", "'application_id' isn't 'app_' and 26 Crockford characters: "
            "ENVELOPE_MALFORMED, before any lookup (P).",
            lambda h: h.update(application_id="not-an-application"), "ENVELOPE_MALFORMED")
    variant("wrong-alg", "'alg' is RSA-OAEP, not RSA-OAEP-256: ENVELOPE_MALFORMED.",
            lambda h: h.update(alg="RSA-OAEP"), "ENVELOPE_MALFORMED")
    variant("wrong-enc", "'enc' is A128GCM, not A256GCM: ENVELOPE_MALFORMED.",
            lambda h: h.update(enc="A128GCM"), "ENVELOPE_MALFORMED")
    variant("wrong-typ", "'typ' is JWT, not identity-action: ENVELOPE_MALFORMED.",
            lambda h: h.update(typ="JWT"), "ENVELOPE_MALFORMED")
    variant("context-not-object", "'context' is a string, not an object: ENVELOPE_MALFORMED (the structure stage).",
            lambda h: h.update(context="x"), "ENVELOPE_MALFORMED")
    raw_variant("header-not-json", "The protected header decodes to text that isn't JSON: ENVELOPE_MALFORMED.",
                "not json", "ENVELOPE_MALFORMED")
    raw_variant("header-not-object", "The protected header is a JSON array, not an object: ENVELOPE_MALFORMED.",
                '["alg","enc"]', "ENVELOPE_MALFORMED")

    # Hostile JSON (schemas/README.md, "Strict JSON"). 'ver' is the field to nest in: a parser that
    # skipped the rule would get as far as the version stage and answer UNSUPPORTED_VERSION.
    raw_variant("header-nesting-32", "'ver' is 31 nested arrays, so the header nests 32 deep, the most "
                "json_max_depth allows: it parses, and the version stage answers UNSUPPORTED_VERSION.",
                replace_once(base, '"ver":1,', f'"ver":{nested(31)},'), "UNSUPPORTED_VERSION")
    raw_variant("header-nesting-33", "'ver' is 32 nested arrays, so the header nests 33 deep, over "
                "json_max_depth: refused before parsing, ENVELOPE_MALFORMED.",
                replace_once(base, '"ver":1,', f'"ver":{nested(32)},'), "ENVELOPE_MALFORMED")
    raw_variant("header-nesting-10000", "'ver' nests 10,000 deep, enough to exhaust a recursive parser's "
                "stack: refused before parsing, ENVELOPE_MALFORMED, never an exception.",
                replace_once(base, '"ver":1,', f'"ver":{nested(9999)},'), "ENVELOPE_MALFORMED")
    raw_variant("header-lone-surrogate", "case_id is the escape \\ud800, a lone surrogate, which isn't text: "
                "ENVELOPE_MALFORMED at parsing, before step 10 judges the value.",
                replace_once(base, '"case_id":"', '"case_id":"\\ud800'), "ENVELOPE_MALFORMED")
    raw_variant("header-nul", "case_id holds the escape \\u0000, NUL, which PostgreSQL can't store as text: "
                "ENVELOPE_MALFORMED at parsing, before step 10 judges the value.",
                replace_once(base, '"case_id":"', '"case_id":"\\u0000'), "ENVELOPE_MALFORMED")
    raw_variant("header-raw-nul", "case_id holds a raw U+0000 byte, not the escape. A raw control character "
                "isn't JSON, though some parsers let one through: ENVELOPE_MALFORMED at parsing.",
                replace_once(base, '"case_id":"', '"case_id":"\x00'), "ENVELOPE_MALFORMED")
    raw_variant("header-overflowed-number", "'ver' is 1e999, which a lenient parser reads as infinity: "
                "ENVELOPE_MALFORMED.", replace_once(base, '"ver":1,', '"ver":1e999,'), "ENVELOPE_MALFORMED")

    parse_header_vector("envelope-four-parts", g, "Four dot-separated parts, not five (the tag is missing): "
                        "ENVELOPE_MALFORMED.", ".".join(p[:4]), fail("ENVELOPE_MALFORMED"))
    parse_header_vector("envelope-header-padded", g, "The protected header is base64url with '=' padding; the "
                        "compact serialization has none: ENVELOPE_MALFORMED.",
                        ".".join([p[0] + "=" * (-len(p[0]) % 4 or 4)] + p[1:]), fail("ENVELOPE_MALFORMED"))

    # The size cap (05 §2): exactly MAX_ENVELOPE passes, one more is ENVELOPE_TOO_LARGE.
    env, n = sized_envelope("envelope/size-192kib", MAX_ENVELOPE)
    parse_header_vector("envelope-size-192kib", g, f"A compact serialization of exactly {MAX_ENVELOPE} characters "
                        f"(192 KiB): at the cap, so it passes. Its enrol record has {n} templates, more than a record "
                        "may have, and trailing spaces; only the size rule is under test.", env, ok_header(env))
    env, n = sized_envelope("envelope/size-192kib-plus-one", MAX_ENVELOPE + 1)
    parse_header_vector("envelope-size-192kib-plus-one", g, f"A compact serialization of {MAX_ENVELOPE + 1} "
                        f"characters (192 KiB + 1): ENVELOPE_TOO_LARGE. Its enrol record has {n} templates, more "
                        "than a record may have, and trailing spaces; only the size rule is under test.", env,
                        fail("ENVELOPE_TOO_LARGE"))


def sized_envelope(label: str, target: int) -> tuple[Envelope, int]:
    """An enrol envelope whose compact serialization is exactly `target` characters."""
    fixed = 4 + len(b64u(bytes(384))) + len(b64u(bytes(12))) + len(b64u(bytes(16)))  # dots, key, IV, tag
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
        env = seal(label, header, plaintext)
        assert len(env.compact) == target, (label, len(env.compact))
        return env, templates
    raise AssertionError("no header padding reaches the target size")


def plain_header(label: str, type_: str) -> dict:
    """A header that passes parse_header, for check_context vectors. Nothing is sealed."""
    enrol, delete = type_ == "enroll", type_ == "delete"
    return make_header(type_, action_id=uk1(UAID_A, f"{label}/action"),
                       vault_key=uk1(UAID_A if enrol else UAID_B, f"{label}/vault-key"),
                       form_instance_id=uuid4_of(f"{label}/form"), case_id=uuid4_of(f"{label}/case"),
                       created_at=ts(minutes=-5), consent_ref=CONSENT if enrol else None,
                       model_sha256=None if delete else M1.model_sha256,
                       meta_sha256=None if delete else sha256_hex(f"{label}/metadata".encode()))


def header_rules() -> None:
    g = "header-rules"

    def parse_vec(name, description, type_, edit=None, code=None):
        kwargs = {} if type_ == "enroll" else {"vault_key": uk1(UAID_B, f"header-rules/{name}/referenced")}
        env = make_action(f"header-rules/{name}", type_, edit_header=edit, **kwargs).envelope
        parse_header_vector(f"header-{name}", g, description, env, fail(code) if code else ok_header(env))

    def context_vec(name, description, type_, edit=None, code=None):
        header = plain_header(f"header-rules/{name}", type_)
        if edit:
            edit(header)
        pure(f"header-{name}", g, description, {"operation": "check_context", "header": header},
             fail(code) if code else {"ok": True})

    def ctx(**changes):
        def edit(h):
            for k, v in changes.items():
                if v is None:
                    h["context"].pop(k, None)
                else:
                    h["context"][k] = v
        return edit

    def both(*edits):
        def edit(h):
            for e in edits:
                e(h)
        return edit

    # parse_header: 07 §3.3 step 6's per-type rules.
    parse_vec("context-unknown-key", "An unknown key, 'device', inside the closed 'context': ENVELOPE_MALFORMED "
              "(step 6).", "enroll", ctx(device="x"), "ENVELOPE_MALFORMED")
    parse_vec("meta-sha256-on-delete", "A delete carrying meta_sha256: ENVELOPE_MALFORMED.", "delete",
              lambda h: h.update(meta_sha256="0" * 64), "ENVELOPE_MALFORMED")
    parse_vec("model-sha256-on-delete", "A delete carrying model_sha256: ENVELOPE_MALFORMED.", "delete",
              lambda h: h.update(model_sha256=M1.model_sha256), "ENVELOPE_MALFORMED")
    parse_vec("model-sha256-missing-on-verify", "A verify with no model_sha256: ENVELOPE_MALFORMED.", "verify",
              lambda h: h.pop("model_sha256"), "ENVELOPE_MALFORMED")
    parse_vec("meta-sha256-missing-on-enroll", "An enrol with no meta_sha256: ENVELOPE_MALFORMED.", "enroll",
              lambda h: h.pop("meta_sha256"), "ENVELOPE_MALFORMED")
    parse_vec("model-sha256-uppercase", "model_sha256 in uppercase hex: ENVELOPE_MALFORMED.", "enroll",
              lambda h: h.update(model_sha256=h["model_sha256"].upper()), "ENVELOPE_MALFORMED")
    parse_vec("verify-valid", "A valid verify header: no consent_ref, both hashes present.", "verify")
    parse_vec("delete-valid", "A valid delete header: no consent_ref and neither hash.", "delete")
    parse_vec("parse-ignores-context-values", "A header whose case_id has a space passes parse_header, which returns "
              "it: context's values are step 10's (check_context), after the ID loop. So a not-owned ID with a bad "
              "case_id is still ID_NOT_OWNED, flagged (loop-not-owned-masks-bad-case-id).", "enroll",
              ctx(case_id="case 0001"))

    # Precedence: one vector for each pair of adjacent stages (schemas/README.md).
    parse_vec("precedence-version-before-structure", "A missing kid and 'ver' 2: the version stage comes first, "
              "since the allow-list is version 1's, so UNSUPPORTED_VERSION (07 §3.3 step 6).", "enroll",
              both(lambda h: h.pop("kid"), lambda h: h.update(ver=2)), "UNSUPPORTED_VERSION")
    parse_vec("precedence-version-before-allow-list", "'ver' 2 with a parameter version 1 doesn't list, as a later "
              "version's envelope would carry (05 §9): UNSUPPORTED_VERSION, not ENVELOPE_MALFORMED (07 §3.3 step 6).", "enroll",
              lambda h: h.update(ver=2, signature_ref="x"), "UNSUPPORTED_VERSION")
    parse_vec("missing-ver", "No 'ver' at all: a required parameter is missing, so ENVELOPE_MALFORMED.", "enroll",
              lambda h: h.pop("ver"), "ENVELOPE_MALFORMED")
    parse_vec("precedence-version-before-type", "'ver' 2 and 'type' reenroll: UNSUPPORTED_VERSION.", "enroll",
              lambda h: h.update(ver=2, type="reenroll"), "UNSUPPORTED_VERSION")
    parse_vec("precedence-version-before-per-type", "'ver' 2 and no model_sha256: UNSUPPORTED_VERSION.", "verify",
              both(lambda h: h.update(ver=2), lambda h: h.pop("model_sha256")), "UNSUPPORTED_VERSION")
    parse_vec("precedence-type-before-attachments", "'type' reenroll and 'attachments' not empty: UNSUPPORTED_TYPE.",
              "enroll", lambda h: h.update(type="reenroll", attachments=[{"type": "image"}]), "UNSUPPORTED_TYPE")
    parse_vec("precedence-attachments-before-per-type", "'attachments' not empty and an enrol with no meta_sha256: "
              "ATTACHMENTS_NOT_SUPPORTED.", "enroll",
              both(lambda h: h.update(attachments=[{"type": "image"}]), lambda h: h.pop("meta_sha256")),
              "ATTACHMENTS_NOT_SUPPORTED")
    parse_vec("precedence-per-type-before-context", "An unknown key in 'context' and a case_id with a space: "
              "parse_header stops at the per-type stage, so ENVELOPE_MALFORMED.", "enroll",
              ctx(device="x", case_id="case 0001"), "ENVELOPE_MALFORMED")

    # check_context: 07 §3.3 step 10, on headers that passed parse_header.
    context_vec("context-enroll-valid", "A valid enrol context, with its consent_ref.", "enroll")
    context_vec("context-verify-valid", "A valid verify context: no consent_ref.", "verify")
    context_vec("context-delete-valid", "A valid delete context: no consent_ref.", "delete")
    context_vec("case-id-space", "A case_id with a space: CONTEXT_INVALID.", "enroll", ctx(case_id="case 0001"),
                "CONTEXT_INVALID")
    context_vec("case-id-65", "A case_id of 65 characters: CONTEXT_INVALID.", "enroll", ctx(case_id="c" * 65),
                "CONTEXT_INVALID")
    context_vec("case-id-64", "A case_id of 64 characters: valid.", "enroll", ctx(case_id="c" * 64))
    context_vec("case-id-empty", "An empty case_id: CONTEXT_INVALID.", "enroll", ctx(case_id=""), "CONTEXT_INVALID")
    context_vec("case-id-trailing-newline", "A case_id ending in a newline: CONTEXT_INVALID. Catches a pattern '$' "
                "that matches before a final newline.", "enroll", ctx(case_id="case-0001\n"), "CONTEXT_INVALID")
    context_vec("case-id-missing", "'context' has no case_id: CONTEXT_INVALID (P; schemas/README.md, 'From schema "
                "errors to codes').", "enroll", ctx(case_id=None), "CONTEXT_INVALID")
    context_vec("form-instance-id-uppercase", "An uppercase form_instance_id: CONTEXT_INVALID.", "enroll",
                ctx(form_instance_id=uuid4_of("header-rules/upper").upper()), "CONTEXT_INVALID")
    context_vec("created-at-no-fraction", "created_at with no fractional digits, as Java's Instant.toString() writes "
                "for a whole second: valid.", "enroll", ctx(created_at="2027-01-15T08:55:00Z"))
    context_vec("created-at-3-digits", "created_at with 3 fractional digits, as producers write: valid.", "enroll",
                ctx(created_at="2027-01-15T08:55:00.120Z"))
    context_vec("created-at-9-digits", "created_at with 9 fractional digits: valid.", "enroll",
                ctx(created_at="2027-01-15T08:55:00.123456789Z"))
    context_vec("created-at-10-digits", "created_at with 10 fractional digits: CONTEXT_INVALID.", "enroll",
                ctx(created_at="2027-01-15T08:55:00.1234567891Z"), "CONTEXT_INVALID")
    context_vec("created-at-no-z", "created_at without 'Z': CONTEXT_INVALID.", "enroll",
                ctx(created_at="2027-01-15T08:55:00.120"), "CONTEXT_INVALID")
    context_vec("created-at-offset", "created_at with '+00:00' instead of 'Z': CONTEXT_INVALID.", "enroll",
                ctx(created_at="2027-01-15T08:55:00.120+00:00"), "CONTEXT_INVALID")
    context_vec("consent-ref-on-verify", "A consent_ref on a verify: CONSENT_REF_INVALID.", "verify",
                ctx(consent_ref=CONSENT), "CONSENT_REF_INVALID")
    context_vec("consent-ref-on-delete", "A consent_ref on a delete: CONSENT_REF_INVALID.", "delete",
                ctx(consent_ref=CONSENT), "CONSENT_REF_INVALID")
    context_vec("consent-ref-missing-on-enroll", "An enrol with no consent_ref: CONSENT_REF_INVALID.", "enroll",
                ctx(consent_ref=None), "CONSENT_REF_INVALID")
    context_vec("consent-ref-malformed", "An enrol whose consent_ref has a space: CONSENT_REF_INVALID.", "enroll",
                ctx(consent_ref="palm consent"), "CONSENT_REF_INVALID")
    context_vec("precedence-context-before-consent", "A verify with a bad case_id and a consent_ref: the context "
                "stage comes first, so CONTEXT_INVALID.", "verify", ctx(case_id="case 0001", consent_ref=CONSENT),
                "CONTEXT_INVALID")
    context_vec("precedence-missing-case-id-and-consent", "An enrol with neither case_id nor consent_ref: "
                "CONTEXT_INVALID.", "enroll", ctx(case_id=None, consent_ref=None), "CONTEXT_INVALID")


# --------------------------------------------------------------------------------------------
# pure: sealed records (05 §3)


def edited(base, fn):
    """A deep copy of base, changed by fn."""
    copy_ = copy.deepcopy(base)
    fn(copy_)
    return copy_


def records() -> None:
    g = "records"

    def vec(name, description, type_, record, expect, header_model=M1.model_sha256, registered=DIM):
        text = record if isinstance(record, str) else compact_json(record)
        delete = type_ == "delete"
        inputs = {"operation": "check_record", "type": type_, "record": text,
                  "header_model_sha256": None if delete else header_model,
                  "registered_embedding_dim": None if delete else registered}
        pure(f"records-{name}", g, description, inputs, expect)

    def drop_hand_add_hands(r):
        r.pop("hand")
        r["hands"] = ["left"]

    def null_poses(r):
        for t in r["templates"]:
            t["pose"] = None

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
    vec("enroll-wrong-dimension", "One template has 511 values, not embedding_dim (512).", "enroll",
        edited(e, lambda r: r["templates"][2].update(vector=embedding("records/511", dim=511))), bad)
    vec("verify-wrong-dimension", "One sample has 513 values.", "verify",
        edited(v, lambda r: r["samples"][0].update(vector=embedding("records/513", dim=513))), bad)
    vec("enroll-dimension-not-the-models", "A consistent record of 256-value templates declaring embedding_dim 256, "
        "under a model registered with 512: a record can't declare its own size (05 §3.1).", "enroll",
        enroll_record("records/dim-256", dim=256), bad)
    vec("verify-dimension-not-the-models", "A consistent verify of 256-value samples, under a model registered "
        "with 512.", "verify", verify_record("records/verify-dim-256", dim=256), bad)
    vec("enroll-not-normalised", "One template's L2 norm is 1.01: |‖v‖ − 1| is not below 1e-3.", "enroll",
        edited(e, lambda r: r["templates"][1].update(vector=embedding("records/norm-1.01", norm=1.01))), bad)
    vec("enroll-within-tolerance", "One template's L2 norm is 1.0005, within 1e-3: valid.", "enroll",
        edited(e, lambda r: r["templates"][1].update(vector=embedding("records/norm-1.0005", norm=1.0005))), {"ok": True})
    vec("enroll-nan", "One template holds a NaN, so its norm is NaN. A check written as 'reject if |‖v‖ − 1| "
        ">= 1e-3' would let it through.", "enroll",
        edited(e, lambda r: r["templates"][0].update(vector=embedding("records/nan", nan=True))), bad)
    vec("enroll-nan-literal", "A pose's scale is the token NaN, which isn't JSON.", "enroll",
        replace_once(compact_json(e), '"scale":1.0},"vector":"' + e["templates"][0]["vector"],
                     '"scale":NaN},"vector":"' + e["templates"][0]["vector"]), bad)
    vec("enroll-version-float", "'ver' written 1.0, not the integer token 1.", "enroll",
        edited(e, lambda r: r.update(ver=1.0)), bad)
    vec("enroll-33-templates", "33 templates; a record has at most 32 (05 §3.1).", "enroll",
        enroll_record("records/33", n=MAX_ITEMS + 1), bad)
    vec("verify-33-samples", "33 samples; a record has at most 32 (05 §3.2), which bounds the scores one verify "
        "reveals.", "verify", verify_record("records/33-samples", hands=("left",) * (MAX_ITEMS + 1)), bad)
    vec("enroll-missing-hand", "An enrol record with no 'hand'.", "enroll", edited(e, lambda r: r.pop("hand")), bad)
    vec("enroll-hands-list", "An enrol record with a 'hands' list instead of 'hand': one hand per record (D48).",
        "enroll", edited(e, drop_hand_add_hands), bad)
    vec("enroll-missing-strategy", "An enrol record with no 'strategy'.", "enroll",
        edited(e, lambda r: r.pop("strategy")), bad)
    vec("enroll-strategy-pattern", "A strategy outside [a-z0-9._-]{1,64}.", "enroll",
        edited(e, lambda r: r.update(strategy="Palm Enrol v1")), bad)
    vec("enroll-model-mismatch", "The record's model.model_sha256 differs from the header's.", "enroll", e, bad,
        header_model=M2.model_sha256)
    vec("enroll-pose-null", "Every template's pose is null, as for unguided captures: valid.", "enroll",
        edited(e, null_poses), {"ok": True})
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

    # Hostile JSON. Records allow unknown fields, so a field is where an attacker would hide it.
    e_text = compact_json(e)
    vec("enroll-nesting-32", "An unknown field of 31 nested arrays, so the record nests 32 deep, the most "
        "json_max_depth allows: valid, since readers ignore unknown fields.", "enroll",
        e_text[:-1] + f',"x":{nested(31)}}}', {"ok": True})
    vec("enroll-nesting-33", "An unknown field of 32 nested arrays: the record nests 33 deep, over "
        "json_max_depth.", "enroll", e_text[:-1] + f',"x":{nested(32)}}}', bad)
    vec("delete-nesting-10000", "A delete record with an unknown field nested 10,000 deep. Anyone with the "
        "public transport key can seal one, and PersonalID can't see it: it must be refused, never raise.",
        "delete", '{"ver":1,"reason":"other","x":' + nested(9999) + "}", bad)
    vec("delete-lone-surrogate", "A delete note holding the escape \\ud800, a lone surrogate, which isn't text "
        "and couldn't be stored.", "delete", '{"ver":1,"reason":"other","note":"\\ud800"}', bad)
    vec("delete-nul", "A delete note holding the escape \\u0000, NUL, which PostgreSQL can't store as text.",
        "delete", '{"ver":1,"reason":"other","note":"a\\u0000b"}', bad)
    vec("enroll-nul-in-key", "An unknown field whose name is the escape \\u0000, NUL: refused at parsing, though "
        "readers would ignore the field.", "enroll", e_text[:-1] + ',"\\u0000":1}', bad)
    # Where the NUL rule stops, so a port that refuses too much fails too.
    vec("delete-control-escapes", "A delete note holding the escapes \\u0001 and \\u001f: control characters "
        "PostgreSQL stores, so valid. Only NUL is refused.", "delete",
        '{"ver":1,"reason":"other","note":"a\\u0001\\u001fb"}', {"ok": True})
    vec("delete-escaped-backslash-u0000", "A delete note holding an escaped backslash, then u0000. The decoded "
        "note is those six characters and holds no NUL, so valid: check the decoded text, not the raw text.",
        "delete", '{"ver":1,"reason":"other","note":"\\\\u0000"}', {"ok": True})
    vec("enroll-overflowed-number", "An unknown field holding 1e999, which a lenient parser reads as infinity.",
        "enroll", e_text[:-1] + ',"x":1e999}', bad)


# --------------------------------------------------------------------------------------------
# pure: metadata (05 §4)


def metadata() -> None:
    g = "metadata"

    def vec(name, description, type_, data, expect, *, meta_sha256=None, model_sha256=M1.model_sha256):
        if isinstance(data, str):
            data = data.encode("utf-8")
        if meta_sha256 is None and data is not None:
            meta_sha256 = sha256_hex(data)
        header = {"meta_sha256": meta_sha256, "model_sha256": model_sha256} if type_ != "delete" else {}
        pure(f"metadata-{name}", g, description,
             {"operation": "check_metadata", "type": type_, "metadata": None if data is None else b64u(data),
              "header": header}, expect)

    bad = fail("META_INVALID")
    enroll = metadata_doc("enroll", enroll_record("metadata/enroll"))
    verify = metadata_doc("verify", verify_record("metadata/verify"))

    def text(base, fn=None):
        return compact_json(edited(base, fn) if fn else base)

    e_text, v_text = text(enroll), text(verify)
    vec("enroll-valid", "A valid metadata-enroll v1 document in canonical text, with its meta_sha256.", "enroll",
        e_text, {"ok": True, "meta_sha256": sha256_hex(e_text.encode())})
    vec("verify-valid", "A valid metadata-verify v1 document in canonical text, with its meta_sha256.", "verify",
        v_text, {"ok": True, "meta_sha256": sha256_hex(v_text.encode())})
    two = compact_json(metadata_doc("verify", verify_record("metadata/verify-two", hands=("left", "right"))))
    vec("verify-two-hands", "A verify of a left and a right sample: hands has both.", "verify", two, {"ok": True})

    widest = edited(enroll, lambda d: d.update(
        commcare_version="v" * 64, identity_app_version="v" * 64,
        device={"manufacturer": "M" * 64, "model": "D" * 64, "sdk_int": 99, "abi": "armeabi-v7a"},
        strategy="s" * 64, self_consistency=-0.123456789012345,
        captures=[dict(capture("left", i, None), attempts=100, capture_ms=600000, engaged_ms=600000,
                       outline_rotation=359, outline_scale=3.123456789012345, handedness_score=0.123456789012345)
                  for i in range(MAX_ITEMS)]))
    widest_text = compact_json(widest)
    assert len(widest_text) < MAX_METADATA, len(widest_text)
    vec("widest-honest", f"32 captures with every value at its widest: {len(widest_text)} bytes, valid and well "
        "under the 16 KiB cap (05 §4).", "enroll", widest_text, {"ok": True})
    reordered = compact_json(dict(reversed(list(enroll.items()))))
    vec("reordered", "enroll-valid's content with its keys in another order: canonical text, but different bytes, "
        "so it doesn't hash to the header's meta_sha256.", "enroll", reordered, fail("META_MISMATCH"),
        meta_sha256=sha256_hex(e_text.encode()))
    vec("padding-whitespace", "enroll-valid with a space after one colon. Whitespace outside strings is slack a "
        "covert channel could use (05 §4's canonical text).", "enroll",
        replace_once(e_text, '"ver":1,', '"ver": 1,'), bad)
    vec("indented", "enroll-valid re-serialised with indentation.", "enroll", json.dumps(enroll, indent=2), bad)
    vec("byte-order-mark", "enroll-valid behind a UTF-8 byte-order mark.", "enroll",
        b"\xef\xbb\xbf" + e_text.encode(), bad)
    vec("utf-16", "enroll-valid encoded as UTF-16, which a lenient parser would detect and accept.", "enroll",
        e_text.encode("utf-16"), bad)
    vec("non-ascii-device", "device.model holds 'é', as UTF-8: every string is printable ASCII.", "enroll",
        json.dumps(edited(enroll, lambda d: d["device"].update(model="Téléphone 1")), separators=(",", ":"),
                   ensure_ascii=False), bad)
    vec("unicode-escape", "device.model holds a \\u escape. Escapes other than \\\" and \\\\ are slack too (P).",
        "enroll", replace_once(e_text, '"model":"Test Device 1"', '"model":"Test Devic\\u0065 1"'), bad)
    vec("quote-escape", "commcare_version holds a double quote, written \\\": printable ASCII, so valid.", "enroll",
        text(enroll, lambda d: d.update(commcare_version='2.66.0 "beta"')), {"ok": True})
    number_24 = "0.9700000000000000000000"
    number_25 = number_24 + "0"
    assert len(number_24) == LIMITS["metadata_number_max_chars"]
    first_score = '"handedness_score":0.97'
    vec("number-24-characters", "A handedness_score written with 24 characters: at the limit, so valid.", "enroll",
        replace_once(e_text, first_score + "}", f'"handedness_score":{number_24}}}'), {"ok": True})
    vec("number-25-characters", "A handedness_score written with 25 characters: long numbers are slack.", "enroll",
        replace_once(e_text, first_score + "}", f'"handedness_score":{number_25}}}'), bad)
    vec("number-exponent", "A handedness_score written 9.7e-1: within the length limit, so valid; the canonical "
        "text bounds a number's length, not its form.", "enroll",
        replace_once(e_text, first_score + "}", '"handedness_score":9.7e-1}'), {"ok": True})
    vec("nan", "self_consistency is the token NaN, which isn't JSON.", "enroll",
        replace_once(e_text, '"self_consistency":0.81', '"self_consistency":NaN'), bad)
    vec("version-float", "'ver' written 1.0, not the integer token 1.", "enroll",
        replace_once(e_text, '"ver":1,', '"ver":1.0,'), bad)
    pad = '"padding":"'
    at_cap = e_text[:-1] + "," + pad + "x" * (MAX_METADATA - len(e_text) - len(pad) - 2) + '"}'
    assert len(at_cap) == MAX_METADATA
    vec("at-16kib", f"A document of exactly {MAX_METADATA} bytes, padded with an unknown field: it passes the size "
        "check and then fails its schema, so META_INVALID, not META_TOO_LARGE.", "enroll", at_cap, bad)
    over_cap = at_cap[:-2] + 'x"}'
    vec("over-16kib", f"The same document one byte longer ({MAX_METADATA + 1} bytes): META_TOO_LARGE.", "enroll",
        over_cap, fail("META_TOO_LARGE"))
    vec("missing", "An enrol submitted without its metadata document.", "enroll", None, fail("META_MISSING"),
        meta_sha256=sha256_hex(e_text.encode()))
    vec("on-delete", "A delete submitted with a metadata document (07 §3.3 step 12).", "delete", e_text, bad)
    vec("landmarks", "An unknown field holding hand landmarks: biometric, never metadata (05 §4, §11 item 8).",
        "enroll", text(enroll, lambda d: d.update(landmarks=[[0.1, 0.2, 0.0]] * 21)), bad)
    vec("presence-score", "A capture with presence_score, dropped in D49.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(presence_score=0.9)), bad)
    vec("capture-pose-index", "A capture with a 'pose' index, dropped in D49.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(pose=0)), bad)
    vec("unguided-capture", "A capture of an unguided photo: both outline fields null.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(outline_rotation=None, outline_scale=None)), {"ok": True})
    vec("outline-half-null", "outline_rotation null but outline_scale set: the two are null together (P).",
        "enroll", text(enroll, lambda d: d["captures"][0].update(outline_rotation=None)), bad)
    vec("handedness-lowercase", "handedness 'left': MediaPipe's casing is 'Left', verbatim.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(handedness="left")), bad)
    vec("handedness-null", "handedness and handedness_score both null: valid.", "verify",
        text(verify, lambda d: d["captures"][0].update(handedness=None, handedness_score=None)), {"ok": True})
    vec("self-consistency-on-verify", "self_consistency on a verify document.", "verify",
        text(verify, lambda d: d.update(self_consistency=0.8)), bad)
    vec("enroll-two-hands", "Two hands on an enrol document.", "enroll",
        text(enroll, lambda d: d.update(hands=["left", "right"])), bad)
    vec("enroll-missing-self-consistency", "An enrol document without self_consistency.", "enroll",
        text(enroll, lambda d: d.pop("self_consistency")), bad)
    vec("abi-unknown", "device.abi 'arm64', outside the four ABIs.", "enroll",
        text(enroll, lambda d: d["device"].update(abi="arm64")), bad)
    vec("outline-rotation-360", "outline_rotation 360, above 359.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(outline_rotation=360)), bad)
    vec("outline-scale-zero", "outline_scale 0; it must be above 0.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(outline_scale=0)), bad)
    vec("outline-scale-4", "outline_scale 4, the maximum: valid.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(outline_scale=4)), {"ok": True})
    vec("handedness-score-above-1", "handedness_score 1.01.", "enroll",
        text(enroll, lambda d: d["captures"][0].update(handedness_score=1.01)), bad)
    vec("captures-33", "33 captures; at most 32.", "enroll",
        text(enroll, lambda d: d.update(captures=[capture("left", i, None) for i in range(MAX_ITEMS + 1)])), bad)
    vec("sdk-int-20", "device.sdk_int 20, below 21.", "enroll", text(enroll, lambda d: d["device"].update(sdk_int=20)), bad)
    vec("version-not-printable", "commcare_version holds a tab, written \\t: not printable ASCII.", "enroll",
        text(enroll, lambda d: d.update(commcare_version="2.66\t0")), bad)
    vec("hands-repeated", "hands ['left', 'left'] on a verify: values are unique.", "verify",
        text(verify, lambda d: d.update(hands=["left", "left"])), bad)
    vec("ver-2", "Metadata 'ver' 2, which this version doesn't know.", "enroll", text(enroll, lambda d: d.update(ver=2)), bad)
    dup = replace_once(e_text, '"strategy":', '"strategy":"palm.other.v1","strategy":')
    vec("duplicate-key", "'strategy' appears twice. A duplicate key is META_INVALID.", "enroll", dup, bad)
    vec("model-mismatch", "The document is canonical, hashes to meta_sha256 and passes its schema, but its "
        "model_sha256 differs from the header's: META_MISMATCH.", "enroll",
        text(enroll, lambda d: d.update(model_sha256=M2.model_sha256)), fail("META_MISMATCH"))
    deep = e_text[:-1] + f',"x":{nested(4999)}}}'
    assert len(deep) < MAX_METADATA
    vec("nesting-5000", "An unknown field nested 5,000 deep: canonical text, under the 16 KiB cap and hashing "
        "to meta_sha256, yet it would exhaust a recursive parser's stack. Refused, META_INVALID.", "enroll",
        deep, bad)


# --------------------------------------------------------------------------------------------
# pure: palm_model.json, as register_model's check of it (05 §8)


def model_configs() -> None:
    g = "model-config"
    config = M1.model_config

    def vec(name, description, text, expect):
        pure(f"model-config-{name}", g, description, {"operation": "check_model_config", "model_config": text},
             expect)

    def edit(old, new):
        return replace_once(config, old, new)

    bad = fail("MODEL_INVALID")
    vec("valid", "The synthetic bundle's palm_model.json: its default threshold and embedding size.", config,
        {"ok": True, "default_threshold": M1.threshold, "embedding_dim": DIM})
    for value, name in (("-1", "minus-1"), ("1", "plus-1")):
        vec(f"threshold-{name}", f"default_threshold {value}, at the edge of the range: valid.",
            edit('"default_threshold": 0.5', f'"default_threshold": {value}'),
            {"ok": True, "default_threshold": int(value), "embedding_dim": DIM})
    cases = (
        ("nan", "default_threshold is the token NaN, which isn't JSON", '"default_threshold": NaN'),
        ("negative-infinity", "default_threshold is -Infinity, which isn't JSON", '"default_threshold": -Infinity'),
        ("overflowed", "default_threshold is 1e999, which a lenient parser reads as infinity",
         '"default_threshold": 1e999'),
        ("huge-integer", "default_threshold is a 400-digit integer, which overflows a float conversion",
         '"default_threshold": ' + "9" * 400),
        ("string", "default_threshold is the string \"0.5\"", '"default_threshold": "0.5"'),
        ("out-of-range", "default_threshold is 1.5, outside -1 to 1", '"default_threshold": 1.5'),
        ("duplicate", "default_threshold appears twice, so two parsers could read different defaults",
         '"default_threshold": 0.5,\n  "default_threshold": -1.0'),
        ("lone-surrogate", "a string holds the escape \\ud800, a lone surrogate, which isn't text",
         '"default_threshold": 0.5,\n  "label": "\\ud800"'),
        ("nul", "a string holds the escape \\u0000, NUL, which PostgreSQL can't store as text",
         '"default_threshold": 0.5,\n  "label": "palm\\u0000v1"'),
        ("nesting-10000", "an unknown field nests 10,000 deep",
         '"default_threshold": 0.5,\n  "x": ' + nested(9999)),
    )
    for name, what, replacement in cases:
        vec(name, f"palm_model.json, but {what}: MODEL_INVALID.", edit('"default_threshold": 0.5', replacement), bad)
    vec("threshold-missing", "palm_model.json with no default_threshold: MODEL_INVALID.",
        edit('  "default_threshold": 0.5,\n', ''), bad)
    vec("embedding-dim-missing", "palm_model.json with no embedding_dim: MODEL_INVALID.",
        edit(f'  "embedding_dim": {DIM},\n', ''), bad)
    vec("embedding-dim-float", "embedding_dim written 512.0, which isn't an integer token: MODEL_INVALID.",
        edit(f'"embedding_dim": {DIM},', f'"embedding_dim": {DIM}.0,'), bad)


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
        config = config or {"sha256": sha256_hex(manifest_text.encode("utf-8")), "model_sha256": M1.model_sha256}
        pure(f"manifest-{name}", g, description,
             {"operation": "verify_bundle", "config_resource": config, "manifest": manifest_text,
              "files": files if files is not None else M1.file_contents(), "installed": installed}, expect)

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
    notes = b"Synthetic release notes. Not a model file.\n"
    extra = M1.manifest()
    extra["files"] = extra["files"] + [{"name": "NOTES.txt", "role": "notes", "sha256": sha256_hex(notes),
                                        "size": len(notes)}]
    extra_text = Bundle.text(extra)
    bundle_vec("extra-role-file", "A bundle with a fourth file under a role that isn't a model role: it verifies, "
               "and model_sha256 ignores it.", extra_text, ok(extra_text),
               files=dict(M1.file_contents(), **{"NOTES.txt": b64u(notes)}))
    dup = M1.manifest()
    substitute = palm_model_config(0.1, "substitute").encode()
    dup["files"] = dup["files"] + [{"name": "palm_model.json", "role": "extra_config", "sha256": sha256_hex(substitute),
                                    "size": len(substitute)}]
    bundle_vec("duplicate-file-name", "palm_model.json is listed twice: as model_config with the genuine hash, and "
               "under another role with a substitute's. A verifier that indexes files by name could check the "
               "served file against either: MANIFEST_INVALID.", Bundle.text(dup), fail("MANIFEST_INVALID"))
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

ADMIN = {"kind": "personalid_admin", "ref": "1"}
CLIENT = {"kind": "identity_client", "ref": "7"}


def command(name: str, args: dict, label: str, at: str, issued_by: dict = ADMIN) -> dict:
    return {"ver": 1, "type": "command", "command_id": uuid4_of(f"{label}/command"), "command": name,
            "issued_at": at, "issued_by": dict(issued_by), "args": args}


def command_result(cmd: dict, at: str, status="ok", code=None, result=None) -> dict:
    return {"ver": 1, "type": "command_result", "command_id": cmd["command_id"], "command": cmd["command"],
            "status": status, "code": code, "processed_at": at, "result": result}


def flag(code: str, a: Action, at: str, submitter: str, *, flag_id, related: str | None = None) -> dict:
    notice = {"ver": 1, "type": "flag", "flag_id": flag_id, "code": code, "vault_id": VAULT_A,
              "application_id": APP_A, "submitter_uaid": submitter, "received_at": at, "action_type": a.type,
              "action_id": a.action_id, "vault_key": a.vault_key}
    if related:
        notice["related_action_id"] = related
    notice["envelope_sha256"] = a.envelope.sha256
    return notice


def result_doc(a: Action, at: str, status="ok", code=None, **body) -> dict:
    r = {"ver": 1, "action_id": a.action_id, "type": a.type, "vault_key": a.vault_key, "status": status,
         "code": code, "processed_at": at}
    r.update(body)
    return r


def action_result(a: Action, at: str, status="ok", code=None, **body) -> dict:
    return {"ver": 1, "type": "action_result", "action_id": a.action_id, "result": result_doc(a, at, status, code, **body)}


def rejected(a: Action, at: str, code: str) -> dict:
    return action_result(a, at, "rejected", code)


COMMAND_RESULTS = {
    "create_vault": {"kid": KID_A},
    "register_application": {},
    "delete_entry": {"tombstoned": True, "pre_tombstoned": False},
    "rotate_transport_key": {"retired_kid": KID_A, "new_kid": KID_A2},
    "register_model": {"model_sha256": M1.model_sha256, "default_threshold": M1.threshold},
}


def messages() -> None:
    g = "messages"
    a = make_action("messages/enroll", "enroll")
    at = ts(minutes=1)
    done = ts(minutes=2)

    def vec(name, description, schema, doc, valid=True):
        validate(f"messages-{name}", g, description, schema, doc, valid)

    def check(name, description, direction, message, code=None):
        pure(f"messages-check-{name}", g, description, {"operation": "check_message", "direction": direction,
                                                        "message": message}, fail(code) if code else {"ok": True})

    vec("inbox-action", "An inbox action: envelope, submitter's uaid and received_at.", "inbox.v1", a.inbox(at))
    args = {
        "create_vault": {"vault_id": VAULT_A, "applications": [{"application_id": APP_A, "id_schemes": ["uk-1"]}]},
        "register_application": {"vault_id": VAULT_A, "application_id": APP_B, "id_schemes": ["uk-1"]},
        "delete_entry": {"vault_id": VAULT_A, "application_id": APP_A, "vault_key": a.vault_key,
                         "reason": "consent_withdrawn"},
        "rotate_transport_key": {"vault_id": VAULT_A, "kid": KID_A, "retired_at": at},
        "register_model": M1.register_args(),
    }
    built = {}
    for name in args:
        issued_by = CLIENT if name in ("create_vault", "register_application") else ADMIN
        built[name] = cmd = command(name, args[name], f"messages/{name}", at, issued_by)
        slug = name.replace("_", "-")
        vec(f"inbox-command-{slug}", f"An inbox {name} command, issued by {issued_by['kind']}.", "inbox.v1", cmd)
        vec(f"outbox-command-result-{slug}", f"The vault's ok command_result for {name}, with its result shape.",
            "outbox.v1", command_result(cmd, done, result=COMMAND_RESULTS[name]))
    vec("inbox-flag-collision", "A flag notice for an ID collision, naming the earlier action.", "inbox.v1",
        flag("ID_COLLISION", a, at, UAID_B, flag_id=uuid4_of("messages/flag"), related=uk1(UAID_A, "messages/earlier")))
    vec("inbox-flag-not-owned", "A flag notice for ID_NOT_OWNED.", "inbox.v1",
        flag("ID_NOT_OWNED", a, at, UAID_B, flag_id=uuid4_of("messages/flag2")))
    vec("inbox-flag-other-code", "A flag notice with a code that isn't flagged today: the schema checks the code's "
        "pattern, not a list, so a newer PersonalID's notice reaches the vault (P).", "inbox.v1",
        flag("KEY_UNKNOWN", a, at, UAID_B, flag_id=uuid4_of("messages/flag3")))
    vec("inbox-flag-code-lowercase", "A flag notice whose code is outside the code pattern.", "inbox.v1",
        flag("id_collision", a, at, UAID_B, flag_id=uuid4_of("messages/flag5"), related=uk1(UAID_A, "messages/x")), False)
    vec("inbox-flag-collision-without-related", "An ID_COLLISION flag notice that doesn't name the earlier action.",
        "inbox.v1", flag("ID_COLLISION", a, at, UAID_B, flag_id=uuid4_of("messages/flag4")), False)
    vec("inbox-unknown-type", "An inbox message of unknown type.", "inbox.v1", {"ver": 1, "type": "status"}, False)
    vec("inbox-version-float", "An inbox action whose 'ver' is written 1.0.", "inbox.v1", dict(a.inbox(at), ver=1.0),
        False)
    vec("inbox-action-id-trailing-newline", "An inbox action whose action_id ends in a newline. The rules of "
        "schemas/README.md hold in every schema a $ref reaches, here inbox-action.v1 through inbox.v1, so '$' is "
        "the end of the string.", "inbox.v1", dict(a.inbox(at), action_id=a.action_id + "\n"), False)
    vec("inbox-unknown-command", "A command this version doesn't define, from an admin. Its wrapper is valid, so it "
        "reaches the vault, which answers ARGS_INVALID (P; vault-unknown-command).", "inbox.v1",
        dict(built["delete_entry"], command="purge_everything", args={"vault_id": VAULT_A}))
    vec("inbox-command-name-pattern", "A command name outside the command-name pattern.", "inbox.v1",
        dict(built["delete_entry"], command="Delete-Entry"), False)
    vec("inbox-issued-by-integer", "issued_by.ref as an integer; it is a decimal string (review B1.2).", "inbox.v1",
        dict(built["delete_entry"], issued_by={"kind": "personalid_admin", "ref": 1}), False)
    vec("inbox-delete-entry-bad-reason", "delete_entry with a reason outside 05 §3.3's list.", "inbox.v1",
        dict(built["delete_entry"], args=dict(args["delete_entry"], reason="changed_mind")), False)
    two_roles = M1.register_args()
    two_roles["files"] = two_roles["files"][:2]
    vec("inbox-register-model-two-roles", "register_model naming only two of the three model roles.", "inbox.v1",
        dict(built["register_model"], args=two_roles), False)
    for name in ("delete_entry", "rotate_transport_key"):
        vec(f"inbox-{name.replace('_', '-')}-by-client", f"{name} issued by an identity_client: Connect provisions "
            "only (07 §6.2, 'Who may issue what').", "inbox.v1", dict(built[name], issued_by=CLIENT), False)
    vec("inbox-register-model-by-client", "register_model issued by an identity_client: valid, as the follow-on of "
        "its create_vault or register_application (07 §6.2).", "inbox.v1", dict(built["register_model"], issued_by=CLIENT))
    vec("inbox-create-vault-by-admin", "create_vault issued by an admin, as a retry of a vault stuck in pending_keys "
        "(07 §5).", "inbox.v1", dict(built["create_vault"], issued_by=ADMIN))

    vec("outbox-action-result", "An outbox action_result wrapping an ok enrol result.", "outbox.v1",
        action_result(a, done, model_sha256=M1.model_sha256, enroll={"hand": "left", "templates_stored": 5}))
    vec("outbox-command-result-rejected", "register_model rejected with MODEL_INVALID; result is null.", "outbox.v1",
        command_result(built["register_model"], done, "rejected", "MODEL_INVALID"))
    vec("outbox-command-result-error", "A command that failed permanently: status error.", "outbox.v1",
        command_result(built["create_vault"], done, "error"))
    vec("outbox-command-result-unlisted-code", "A rejected command with a code the list doesn't have yet, which "
        "matches the pattern: valid, so it doesn't go to the DLQ (P).", "outbox.v1",
        command_result(built["delete_entry"], done, "rejected", "VAULT_DRAINING"))
    vec("outbox-command-result-unknown-command", "The vault's answer to a command it doesn't know: rejected, "
        "ARGS_INVALID, naming the command (P).", "outbox.v1",
        command_result(dict(built["delete_entry"], command="purge_everything"), done, "rejected", "ARGS_INVALID"))
    vec("outbox-command-result-ok-with-code", "An ok command_result carrying a code.", "outbox.v1",
        command_result(built["register_application"], done, "ok", "ARGS_INVALID", {}), False)
    vec("outbox-command-result-rejected-with-result", "A rejected command_result carrying a result object.",
        "outbox.v1", command_result(built["register_model"], done, "rejected", "MODEL_INVALID",
                                    COMMAND_RESULTS["register_model"]), False)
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
    ok_result = action_result(a, done, model_sha256=M1.model_sha256, enroll={"hand": "left", "templates_stored": 5})
    vec("outbox-missing-wrapper", "An action_result without the {ver, type} wrapper (review B1.2).", "outbox.v1",
        {k: v for k, v in ok_result.items() if k != "ver"}, False)
    vec("outbox-result-version-float", "An action_result whose result's 'ver' is written 1.0. The rules of "
        "schemas/README.md hold in every schema a $ref reaches, here result.v1 through outbox.v1, so 1.0 isn't an "
        "integer.", "outbox.v1", dict(ok_result, result=dict(ok_result["result"], ver=1.0)), False)

    # check_message: the schema, then the cross-field rules a schema can't state.
    check("inbox-action", "An inbox action consistent with its envelope.", "inbox", a.inbox(at))
    check("inbox-action-id-mismatch", "An inbox action whose action_id isn't its envelope header's: "
          "ACTION_ID_MISMATCH.", "inbox", dict(a.inbox(at), action_id=uk1(UAID_A, "messages/claimed")),
          "ACTION_ID_MISMATCH")
    check("inbox-envelope-sha256-mismatch", "An inbox action whose envelope_sha256 isn't its envelope's: "
          "ENVELOPE_SHA256_MISMATCH.", "inbox", dict(a.inbox(at), envelope_sha256=sha256_hex(b"another envelope")),
          "ENVELOPE_SHA256_MISMATCH")
    check("outbox-action-result", "An action_result whose wrapper and result name the same action.", "outbox",
          ok_result)
    check("outbox-action-result-id-mismatch", "An action_result whose wrapper names another action than its result: "
          "ACTION_ID_MISMATCH, so PersonalID leaves it unapplied.", "outbox",
          dict(ok_result, action_id=uk1(UAID_A, "messages/other")), "ACTION_ID_MISMATCH")
    check("outbox-transport-key-published", "A published kid that belongs to its vault_id.", "outbox", published)
    check("outbox-kid-vault-mismatch", "A published kid whose vault part isn't the message's vault_id: "
          "KID_VAULT_MISMATCH, so PersonalID leaves it unapplied.", "outbox",
          dict(published, kid=f"{VAULT_B}:t1"), "KID_VAULT_MISMATCH")
    check("schema-invalid", "A message that fails its schema: MESSAGE_INVALID.", "outbox",
          {"ver": 1, "type": "entry_purged", "vault_id": VAULT_A}, "MESSAGE_INVALID")
    check("inbox-envelope-not-ascii", "An inbox action whose envelope holds a non-ASCII character, so it isn't "
          "a compact serialization: MESSAGE_INVALID, before any digest is taken.", "inbox",
          dict(a.inbox(at), envelope=a.envelope.compact[:-1] + "é"), "MESSAGE_INVALID")
    vec("inbox-envelope-not-compact", "An inbox action whose envelope isn't five base64url parts.", "inbox.v1",
        dict(a.inbox(at), envelope="not an envelope"), False)

    # parse_message: a body as read from the queue, parsed strictly before check_message. Messages aren't
    # allow-lists, so an unknown field is where hostile JSON hides from the schema: each refusal below
    # passes check_message once a lenient parser has read it.
    def parse(name, description, direction, body, code=None):
        pure(f"messages-parse-{name}", g, description, {"operation": "parse_message", "direction": direction,
                                                        "body": body}, fail(code) if code else {"ok": True})

    def with_result_field(value) -> str:
        return compact_json(dict(ok_result, result=dict(ok_result["result"], x=value)))

    inbox_text, outbox_text = compact_json(a.inbox(at)), compact_json(ok_result)
    parse("inbox-action", "An inbox action's body, as read from the queue: strict JSON, then check_message.",
          "inbox", inbox_text)
    parse("outbox-action-result", "An action_result's body, as read from the queue.", "outbox", outbox_text)
    parse("outbox-action-result-id-mismatch", "An action_result body whose wrapper names another action than "
          "its result: parse_message runs check_message's cross-field rules, so ACTION_ID_MISMATCH.", "outbox",
          compact_json(dict(ok_result, action_id=uk1(UAID_A, "messages/other"))), "ACTION_ID_MISMATCH")
    parse("not-json", "A body that isn't JSON: MESSAGE_INVALID.", "inbox", "not json", "MESSAGE_INVALID")
    parse("inbox-nul-in-key", "An inbox action with an unknown field named by the escape \\u0000, NUL, which "
          "PostgreSQL can't store: MESSAGE_INVALID, though readers would ignore the field.", "inbox",
          inbox_text[:-1] + ',"\\u0000":1}', "MESSAGE_INVALID")
    parse("outbox-nul", "An action_result whose result has an unknown field holding the escape \\u0000, NUL: "
          "MESSAGE_INVALID, before PersonalID stores the result.", "outbox", with_result_field("a\x00b"),
          "MESSAGE_INVALID")
    parse("inbox-duplicate-key", "An inbox action naming 'type' twice, with the same value. A lenient parser "
          "keeps one and the message passes its schema; a duplicate key is MESSAGE_INVALID.", "inbox",
          replace_once(inbox_text, '"type":"action"', '"type":"action","type":"action"'), "MESSAGE_INVALID")
    parse("outbox-duplicate-key", "An action_result whose result names 'status' twice, with the same value: "
          "duplicates are refused at any level, so MESSAGE_INVALID.", "outbox",
          replace_once(outbox_text, '"status":"ok"', '"status":"ok","status":"ok"'), "MESSAGE_INVALID")
    parse("inbox-lone-surrogate", "An inbox action with an unknown field holding the escape \\ud800, a lone "
          "surrogate, which isn't text: MESSAGE_INVALID.", "inbox", inbox_text[:-1] + ',"x":"\\ud800"}',
          "MESSAGE_INVALID")
    parse("outbox-lone-surrogate", "An action_result whose result has an unknown field holding the escape "
          "\\ud800, a lone surrogate: MESSAGE_INVALID.", "outbox", with_result_field("\ud800"), "MESSAGE_INVALID")
    parse("outbox-nan", "An action_result whose result has an unknown field holding the token NaN, which "
          "isn't JSON: MESSAGE_INVALID.", "outbox", replace_once(outbox_text, '"result":{', '"result":{"x":NaN,'),
          "MESSAGE_INVALID")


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

    vec("ok-enroll", "status ok, type enroll.", result_doc(e, at, model_sha256=M1.model_sha256,
                                                           enroll={"hand": "left", "templates_stored": 5}))
    vec("ok-verify-pairs", "status ok, type verify, with pairs (05 §6's example shape).",
        result_doc(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4123, "threshold": 0.5,
                                                                "pairs": pairs}))
    vec("ok-verify-no-pairs", "status ok, type verify, without the optional pairs; decision no_match.",
        result_doc(v, at, model_sha256=M1.model_sha256, verify={"decision": "no_match", "score": 0.21, "threshold": 0.5}))
    vec("ok-delete", "status ok, type delete.", result_doc(d, at, delete={"tombstoned": True}))
    vec("rejected", "status rejected with a code: a verify of the wrong hand.", result_doc(v, at, "rejected", "HAND_MISMATCH"))
    vec("rejected-unparsed-header", "status rejected for an envelope whose header the vault couldn't parse: "
        "type and vault_key are null (P).",
        dict(result_doc(v, at, "rejected", "ENVELOPE_MALFORMED"), type=None, vault_key=None))
    vec("error", "status error: a permanent failure, with no code.", result_doc(e, at, "error"))
    vec("error-with-code", "status error with a code.", result_doc(e, at, "error", "INTERNAL_ERROR"))
    vec("unlisted-code", "A rejected result with a code no list has yet, matching the pattern: valid (05 §6, D50).",
        result_doc(v, at, "rejected", "NEW_CODE_FROM_LATER_VAULT"))
    for name, code in (("code-lowercase", "hand_mismatch"), ("code-41-chars", "X" * 41), ("code-leading-digit", "1ABC")):
        vec(name, f"code {code!r} is outside ^[A-Z][A-Z0-9_]{{0,39}}$.", result_doc(v, at, "rejected", code), False)
    vec("ok-with-code", "status ok with a code.", result_doc(d, at, code="HAND_MISMATCH", delete={"tombstoned": True}), False)
    vec("rejected-without-code", "status rejected with a null code.", result_doc(v, at, "rejected"), False)
    vec("ok-verify-missing-threshold", "An ok verify without the threshold applied.",
        result_doc(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4}), False)
    vec("pair-without-score", "A pairs entry without a score.",
        result_doc(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4, "threshold": 0.5,
                                                                "pairs": [{"sample": 0}]}), False)
    too_many = [{"score": 0.1}] * (LIMITS["pairs_max"] + 1)
    vec("pairs-over-limit", f"{LIMITS['pairs_max'] + 1} pairs: at most one per sample and template, 32 × 32 (P).",
        result_doc(v, at, model_sha256=M1.model_sha256, verify={"decision": "match", "score": 0.4, "threshold": 0.5,
                                                                "pairs": too_many}), False)
    vec("ok-enroll-without-enroll", "An ok enrol without its enroll object.", result_doc(e, at, model_sha256=M1.model_sha256),
        False)


# --------------------------------------------------------------------------------------------
# scenarios

PERSONALID = ["P2a", "P2b"]  # P2a's loop and ledger; P2b's statuses, inbox sends and flag notices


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
    return {"step": step, "http": ACCEPTED_HTTP, "code": None, "flagged": False, "sends": [a.inbox(received_at)]}


def refused(step: int, code: str, sends=()) -> dict:
    """A refusal, or DUPLICATE: its HTTP status and flagging are codes.json's."""
    spec = SUBMISSION[code]
    return {"step": step, "http": spec["http"], "code": code, "flagged": spec["flagged"], "sends": list(sends)}


def pid_flag(code: str, a: Action, at: str, submitter: str, related: str | None = None) -> dict:
    return flag(code, a, at, submitter, related=related, flag_id={"$type": "string"})  # minted by PersonalID


def row(a: Action, *flags: str, state: str = "enqueued") -> tuple[str, dict]:
    return a.action_id, {"state": state, "flags": list(flags)}


def personalid(steps: list, *rows) -> dict:
    return {"steps": steps, "ledger": dict(rows)}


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
    return {"steps": steps, "entries": dict(entries), "pending": list(pending), "flagged": list(flagged)}


def vault_step(step: int, *messages, ordered=False) -> dict:
    o = {"step": step, "outbox": list(messages)}
    if ordered:
        o["ordered"] = True
    return o


def entry(a: Action | str, state="active") -> tuple[str, str]:
    return (a if isinstance(a, str) else a.vault_key), state


def flagged(a: Action | str, code: str) -> dict:
    return {"action_id": a if isinstance(a, str) else a.action_id, "code": code}


def minute(i: int) -> str:
    return ts(minutes=i)


def after_park(received_at_minute: int, extra_minutes: int) -> str:
    """A time `extra_minutes` past the park window (05 §7.3) of something received at minute i."""
    return ts(minutes=received_at_minute + extra_minutes, days=PARK.days)


def validation_loop() -> None:
    g = "validation-loop"
    t = minute

    e = make_action("loop/ownership-pass/enroll", "enroll")
    scenario("loop-ownership-pass", g, "worker-a enrols with action_id and vault_key embedding its own uaid: "
             "accepted, ledger row enqueued, the action sent to the inbox.",
             pid_inputs(), [submit(t(1), "worker-a", e)],
             {"personalid": personalid([accepted(0, e, t(1))], row(e))}, {"personalid": PERSONALID})

    foreign = make_action("loop/not-owned/enroll", "enroll", uaid=UAID_A, vault_key=uk1(UAID_B, "loop/not-owned/key"))
    scenario("loop-ownership-fail-action-id", g, "worker-b submits an enrol whose action_id embeds worker-a's uaid: "
             "ID_NOT_OWNED, flagged, and a flag notice goes to the vault. No ledger row.",
             pid_inputs(), [submit(t(1), "worker-b", foreign)],
             {"personalid": personalid([refused(0, "ID_NOT_OWNED", [pid_flag("ID_NOT_OWNED", foreign, t(1), UAID_B)])])},
             {"personalid": PERSONALID})

    masked = make_action("loop/not-owned-bad-case/enroll", "enroll", uaid=UAID_A, case_id="case 0001",
                         vault_key=uk1(UAID_B, "loop/not-owned-bad-case/key"))
    scenario("loop-not-owned-masks-bad-case-id", g, "worker-b submits an enrol whose action_id embeds worker-a's uaid "
             "and whose case_id has a space. The ID loop (07 §3.3 step 9) runs before context's values (step 10), so "
             "the answer is the flagged ID_NOT_OWNED, not CONTEXT_INVALID: a bad case_id can't hide a probe from V3.",
             pid_inputs(), [submit(t(1), "worker-b", masked)],
             {"personalid": personalid([refused(0, "ID_NOT_OWNED", [pid_flag("ID_NOT_OWNED", masked, t(1), UAID_B)])])},
             {"personalid": PERSONALID})

    foreign_key = make_action("loop/not-owned-key/enroll", "enroll", uaid=UAID_B, vault_key=uk1(UAID_A, "loop/not-owned-key/key"))
    scenario("loop-ownership-fail-vault-key-on-enroll", g, "worker-b enrols with its own action_id but a vault key "
             "embedding worker-a's uaid. On enrol the vault key is being created, so it gets the ownership check: "
             "ID_NOT_OWNED, flagged.", pid_inputs(), [submit(t(1), "worker-b", foreign_key)],
             {"personalid": personalid([refused(0, "ID_NOT_OWNED", [pid_flag("ID_NOT_OWNED", foreign_key, t(1), UAID_B)])])},
             {"personalid": PERSONALID})

    enrol = make_action("loop/referenced/enroll", "enroll")
    other_verifies = make_action("loop/referenced/verify", "verify", uaid=UAID_B, vault_key=enrol.vault_key)
    scenario("loop-verify-references-another-members-key", g, "worker-a enrols; worker-b verifies worker-a's vault "
             "key. A referenced vault key gets no ownership check (02 §2.13): both accepted, nothing flagged.",
             pid_inputs(), [submit(t(1), "worker-a", enrol), submit(t(2), "worker-b", other_verifies)],
             {"personalid": personalid([accepted(0, enrol, t(1)), accepted(1, other_verifies, t(2))],
                                       row(enrol), row(other_verifies))}, {"personalid": PERSONALID})

    enrol = make_action("loop/across-roles/enroll", "enroll")
    _, key_slug = uk1_parts(enrol.vault_key)
    reuse = make_action("loop/across-roles/verify", "verify", action_id=uk1_from(UAID_A, key_slug), vault_key=enrol.vault_key)
    scenario("loop-slug-reused-across-roles", g, "worker-a enrols, reserving both its action ID's slug and its vault "
             "key's. A verify whose action_id reuses the vault key's slug (here, the vault key's very string) is an "
             "ID_COLLISION (D32): refused and flagged, and the earlier enrol carries on with the ID_COLLISION flag.",
             pid_inputs(), [submit(t(1), "worker-a", enrol), submit(t(2), "worker-a", reuse)],
             {"personalid": personalid(
                 [accepted(0, enrol, t(1)),
                  refused(1, "ID_COLLISION", [pid_flag("ID_COLLISION", reuse, t(2), UAID_A, enrol.action_id)])],
                 row(enrol, "ID_COLLISION"))}, {"personalid": PERSONALID})

    enrol = make_action("loop/other-user/enroll", "enroll")
    _, action_slug = uk1_parts(enrol.action_id)
    scoop = make_action("loop/other-user/enroll-b", "enroll", uaid=UAID_B, action_id=uk1_from(UAID_B, action_slug))
    scenario("loop-slug-reused-by-another-user", g, "worker-b enrols with an action_id whose UUID is worker-a's earlier "
             "action's, under its own uaid. Slugs are unique across users: ID_COLLISION, both flagged.",
             pid_inputs(), [submit(t(1), "worker-a", enrol), submit(t(2), "worker-b", scoop)],
             {"personalid": personalid(
                 [accepted(0, enrol, t(1)),
                  refused(1, "ID_COLLISION", [pid_flag("ID_COLLISION", scoop, t(2), UAID_B, enrol.action_id)])],
                 row(enrol, "ID_COLLISION"))}, {"personalid": PERSONALID})

    enrol = make_action("loop/replay/enroll", "enroll")
    scenario("loop-replay-same-digest", g, "The same envelope submitted twice by the same member: a replay of an "
             "enqueued row is DUPLICATE (HTTP 200), with the original received_at, and nothing is re-sent.",
             pid_inputs(), [submit(t(1), "worker-a", enrol), submit(t(3), "worker-a", enrol)],
             {"personalid": personalid([accepted(0, enrol, t(1)), refused(1, "DUPLICATE")], row(enrol))},
             {"personalid": PERSONALID})

    first = make_action("loop/digest/enroll", "enroll")
    resent = make_action("loop/digest/enroll-again", "enroll", action_id=first.action_id, vault_key=first.vault_key,
                         case_id=first.case_id, created_at=ts(minutes=-4))
    assert first.envelope.sha256 != resent.envelope.sha256
    scenario("loop-replay-different-digest", g, "The same action_id resubmitted with a different envelope (another "
             "digest) is not a replay: ID_COLLISION, flagged. The notice names the earlier action, which has the same ID.",
             pid_inputs(), [submit(t(1), "worker-a", first), submit(t(2), "worker-a", resent)],
             {"personalid": personalid(
                 [accepted(0, first, t(1)),
                  refused(1, "ID_COLLISION", [pid_flag("ID_COLLISION", resent, t(2), UAID_A, first.action_id)])],
                 row(first, "ID_COLLISION"))}, {"personalid": PERSONALID})

    enrol = make_action("loop/received/enroll", "enroll")
    scenario("loop-replay-of-received-row-is-resent", g, "The inbox send fails: VAULT_UNAVAILABLE (503), the row "
             "stays received. The phone's replay is re-sent with the original received_at and answered as new (202); "
             "the row becomes enqueued. A replay of a received row is never DUPLICATE (05 §1.3).",
             pid_inputs(), [submit(t(1), "worker-a", enrol, inbox_available=False), submit(t(4), "worker-a", enrol)],
             {"personalid": personalid([refused(0, "VAULT_UNAVAILABLE"), accepted(1, enrol, t(1))], row(enrol))},
             {"personalid": PERSONALID})

    enrol = make_action("loop/slug-only/enroll", "enroll")
    _, key_slug = uk1_parts(enrol.vault_key)
    near = make_action("loop/slug-only/verify", "verify", uaid=UAID_B, vault_key=uk1_from(UAID_B, key_slug))
    expiry = after_park(2, 1)
    scenario("loop-slug-only-match", g, "worker-a enrols vault key uk-1-<a>-U; worker-b verifies uk-1-<b>-U, the "
             "same UUID under another uaid. PersonalID does no lookup on referenced vault keys, so it accepts and "
             "flags nothing. The vault looks up the full ID only, finds no entry, parks the verify, never scores it "
             "against the enrol, and resolves it after 30 days as ENROLMENT_NOT_RECEIVED, unflagged (D32, D47 item 12).",
             pid_inputs() | vault_inputs(),
             [submit(t(1), "worker-a", enrol), deliver(t(1), enrol.inbox(t(1))),
              submit(t(2), "worker-b", near), deliver(t(2), near.inbox(t(2))), tick(expiry)],
             {"personalid": personalid([accepted(0, enrol, t(1)), accepted(2, near, t(2))], row(enrol), row(near)),
              "vault": vault_expect([vault_step(1, ok_enroll(enrol, t(1))), vault_step(3),
                                     vault_step(4, rejected(near, expiry, "ENROLMENT_NOT_RECEIVED"))],
                                    entries=[entry(enrol)])},
             {"personalid": PERSONALID, "vault": ["V1c"]})


def out_of_order() -> None:
    g = "out-of-order"
    t = minute

    e = make_action("ooo/order/enroll", "enroll")
    v1 = make_action("ooo/order/verify-1", "verify", uaid=UAID_B, vault_key=e.vault_key)
    v2 = make_action("ooo/order/verify-2", "verify", uaid=UAID_B, vault_key=e.vault_key)
    scenario("ooo-verifies-scored-in-received-order", g, "Two verifies reach the vault before their enrolment, "
             "and in the opposite order to PersonalID's received_at. Both park. When the enrolment arrives it is "
             "stored, then the verifies are scored in received_at order: verify-1, then verify-2.",
             vault_inputs(), [deliver(t(30), v2.inbox(t(20))), deliver(t(31), v1.inbox(t(10))), deliver(t(40), e.inbox(t(40)))],
             {"vault": vault_expect([vault_step(0), vault_step(1),
                                     vault_step(2, ok_enroll(e, t(40)), ok_verify(v1, t(40), M1.threshold),
                                                ok_verify(v2, t(40), M1.threshold), ordered=True)],
                                    entries=[entry(e)])}, {"vault": ["V1c"]})

    v = make_action("ooo/expire/verify", "verify", vault_key=uk1(UAID_A, "ooo/expire/never-enrolled"))
    almost, after = after_park(0, -1), after_park(0, 1)
    scenario("ooo-verify-expires", g, "A verify whose enrolment never arrives stays parked (pending) for 30 days "
             "from PersonalID's received_at, then resolves as ENROLMENT_NOT_RECEIVED with its samples discarded. The "
             "ticks fall a minute either side of the 30 days; the exact boundary isn't tested (P).",
             vault_inputs(), [deliver(t(0), v.inbox(t(0))), tick(almost), tick(after)],
             {"vault": vault_expect([vault_step(0), vault_step(1),
                                     vault_step(2, rejected(v, after, "ENROLMENT_NOT_RECEIVED"))])}, {"vault": ["V1c"]})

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
             vault_inputs(), [deliver(t(1), ve.inbox(t(1))), deliver(t(2), d.inbox(t(2))),
                              deliver(t(3), ve2.inbox(t(3))), deliver(t(4), late.inbox(t(4)))],
             {"vault": vault_expect([vault_step(0), vault_step(1, ok_delete(d, t(2)), rejected(ve, t(2), "ENTRY_WITHDRAWN")),
                                     vault_step(2, rejected(ve2, t(3), "ENTRY_WITHDRAWN")),
                                     vault_step(3, rejected(late, t(4), "ENTRY_WITHDRAWN"))],
                                    entries=[entry(key, "pre_tombstoned")])}, {"vault": ["V1c"]})

    key2 = uk1(UAID_A, "ooo/other-case/key")
    d2 = make_action("ooo/other-case/delete", "delete", uaid=UAID_B, vault_key=key2, case_id=uuid4_of("ooo/other-case/case-1"))
    late2 = make_action("ooo/other-case/enroll", "enroll", vault_key=key2, case_id=uuid4_of("ooo/other-case/case-2"))
    scenario("ooo-delete-before-enrol-other-case", g, "A delete pre-tombstones a key; the late enrolment names a "
             "different case: discarded as CASE_MISMATCH, flagged.",
             vault_inputs(), [deliver(t(1), d2.inbox(t(1))), deliver(t(2), late2.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_delete(d2, t(1))), vault_step(1, rejected(late2, t(2), "CASE_MISMATCH"))],
                                    entries=[entry(key2, "pre_tombstoned")], flagged=[flagged(late2, "CASE_MISMATCH")])},
             {"vault": ["V1c"]})

    key3 = uk1(UAID_A, "ooo/admin/key")
    admin = command("delete_entry", {"vault_id": VAULT_A, "application_id": APP_A, "vault_key": key3,
                                     "reason": "consent_withdrawn"}, "ooo/admin", t(1))
    late3 = make_action("ooo/admin/enroll", "enroll", vault_key=key3)
    scenario("ooo-admin-delete-before-enrol", g, "An admin delete_entry for a key with no entry pre-tombstones it "
             "(pre_tombstoned: true). An admin pre-tombstone has no case, so the late enrolment is discarded as "
             "ENTRY_WITHDRAWN without a case check (D47 item 6).",
             vault_inputs(), [deliver(t(1), admin), deliver(t(2), late3.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, command_result(admin, t(1), result={"tombstoned": True, "pre_tombstoned": True})),
                                     vault_step(1, rejected(late3, t(2), "ENTRY_WITHDRAWN"))],
                                    entries=[entry(key3, "pre_tombstoned")])}, {"vault": ["V1c", "V1d"]})

    e4 = make_action("ooo/unregistered/enroll", "enroll")
    v4 = make_action("ooo/unregistered/verify", "verify", uaid=UAID_B, vault_key=e4.vault_key)
    reg = command("register_model", M1.register_args(), "ooo/unregistered/register", t(3))
    scenario("ooo-unregistered-model-waits-then-scored", g, "No model is registered. An enrolment is stored anyway; "
             "a verify naming the unregistered model waits. When register_model arrives, the vault checks it, "
             "answers with the default threshold it read, and scores the verify with that threshold (D50 A5).",
             vault_inputs(models=()), [deliver(t(1), e4.inbox(t(1))), deliver(t(2), v4.inbox(t(2))), deliver(t(3), reg)],
             {"vault": vault_expect([vault_step(0, ok_enroll(e4, t(1))), vault_step(1),
                                     vault_step(2, command_result(reg, t(3), result={"model_sha256": M1.model_sha256,
                                                                                    "default_threshold": M1.threshold}),
                                                ok_verify(v4, t(3), M1.threshold))],
                                    entries=[entry(e4)])}, {"vault": ["V1c", "V2"]})

    e5 = make_action("ooo/unregistered-expires/enroll", "enroll")
    v5 = make_action("ooo/unregistered-expires/verify", "verify", uaid=UAID_B, vault_key=e5.vault_key)
    later = after_park(2, 1)
    scenario("ooo-unregistered-model-expires", g, "A verify for a model the vault never registers waits like a parked "
             "verify, then resolves 30 days after PersonalID's received_at as MODEL_NOT_REGISTERED, samples discarded.",
             vault_inputs(models=()), [deliver(t(1), e5.inbox(t(1))), deliver(t(2), v5.inbox(t(2))), tick(later)],
             {"vault": vault_expect([vault_step(0, ok_enroll(e5, t(1))), vault_step(1),
                                     vault_step(2, rejected(v5, later, "MODEL_NOT_REGISTERED"))],
                                    entries=[entry(e5)])}, {"vault": ["V1c", "V2"]})


def vault_checks() -> None:
    g = "vault-checks"
    t = minute

    mismatch = make_action("vault/app-mismatch/enroll", "enroll", app=APP_B)
    scenario("vault-application-mismatch", g, "The envelope decrypts under vault A's transport key, but its header "
             "names an Application of another vault: APPLICATION_MISMATCH, flagged. The action belongs to the vault "
             "whose key decrypted it.",
             vault_inputs(), [deliver(t(1), mismatch.inbox(t(1)))],
             {"vault": vault_expect([vault_step(0, rejected(mismatch, t(1), "APPLICATION_MISMATCH"))],
                                    flagged=[flagged(mismatch, "APPLICATION_MISMATCH")])}, {"vault": ["V1c"]})

    odd = make_action("vault/enrol-strategy/enroll", "enroll",
                      record=enroll_record("vault/enrol-strategy/enroll", strategy="palm.enrol.experimental"))
    scenario("vault-enrol-strategy-not-accepted", g, "An enrol whose strategy the palm matcher doesn't accept: "
             "RECORD_INVALID (D50, review B1.7).",
             vault_inputs(), [deliver(t(1), odd.inbox(t(1)))],
             {"vault": vault_expect([vault_step(0, rejected(odd, t(1), "RECORD_INVALID"))])}, {"vault": ["V1c"]})

    e = make_action("vault/verify-strategy/enroll", "enroll")
    wrong = make_action("vault/verify-strategy/verify", "verify", vault_key=e.vault_key,
                        record=verify_record("vault/verify-strategy/verify", strategy=ENROL))
    scenario("vault-verify-strategy-not-accepted", g, "A verify that names the enrolment strategy as its own: the "
             "matcher accepts it only for enrolments, so RECORD_INVALID.",
             vault_inputs(), [deliver(t(1), e.inbox(t(1))), deliver(t(2), wrong.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(e, t(1))), vault_step(1, rejected(wrong, t(2), "RECORD_INVALID"))],
                                    entries=[entry(e)])}, {"vault": ["V1c"]})

    dim = make_action("vault/dim/enroll", "enroll", record=enroll_record("vault/dim/enroll", dim=256))
    scenario("vault-enrol-dimension-not-the-models", g, "An enrol of consistent 256-value templates declaring "
             "embedding_dim 256, under a registered model whose embedding_dim is 512: RECORD_INVALID, nothing stored "
             "(05 §3.1, §8).", vault_inputs(), [deliver(t(1), dim.inbox(t(1)))],
             {"vault": vault_expect([vault_step(0, rejected(dim, t(1), "RECORD_INVALID"))])}, {"vault": ["V1c", "V2"]})

    e2 = make_action("vault/verify-dim/enroll", "enroll")
    short = make_action("vault/verify-dim/verify", "verify", uaid=UAID_B, vault_key=e2.vault_key,
                        record=verify_record("vault/verify-dim/verify", dim=256))
    scenario("vault-verify-dimension-not-the-models", g, "A verify with the entry's model_sha256 but 256-value "
             "samples declaring embedding_dim 256: RECORD_INVALID, unscored. A matcher that broadcast the two sizes "
             "together could leak a projection of the template.",
             vault_inputs(), [deliver(t(1), e2.inbox(t(1))), deliver(t(2), short.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(e2, t(1))), vault_step(1, rejected(short, t(2), "RECORD_INVALID"))],
                                    entries=[entry(e2)])}, {"vault": ["V1c", "V2"]})

    altered = M1.register_args(model_config=replace_once(M1.model_config, '"default_threshold": 0.5', '"default_threshold": 0.1'))
    bad_cfg = command("register_model", altered, "vault/register-config", t(1))
    scenario("vault-register-model-config-hash-mismatch", g, "register_model whose palm_model.json text doesn't hash "
             "to its model_config role (the default threshold was edited in transit): rejected, MODEL_INVALID. "
             "PersonalID can't supply a false default.",
             vault_inputs(models=()), [deliver(t(1), bad_cfg)],
             {"vault": vault_expect([vault_step(0, command_result(bad_cfg, t(1), "rejected", "MODEL_INVALID"))])},
             {"vault": ["V1c", "V2"]})

    bad_sum = command("register_model", M1.register_args(model_sha256=M2.model_sha256), "vault/register-sum", t(1))
    scenario("vault-register-model-sha256-mismatch", g, "register_model whose file hashes don't give its "
             "model_sha256: rejected, MODEL_INVALID.",
             vault_inputs(models=()), [deliver(t(1), bad_sum)],
             {"vault": vault_expect([vault_step(0, command_result(bad_sum, t(1), "rejected", "MODEL_INVALID"))])},
             {"vault": ["V1c", "V2"]})

    base_config = palm_model_config(0.5, "strict")
    strict_cases = (
        ("nan", "default_threshold is the token NaN, which isn't JSON; a lenient parser reads it as nan, and a "
                "'no_match if score < threshold' rule then matches everything",
         replace_once(base_config, '"default_threshold": 0.5', '"default_threshold": NaN')),
        ("negative-infinity", "default_threshold is -Infinity, which isn't JSON and would make every verify a match",
         replace_once(base_config, '"default_threshold": 0.5', '"default_threshold": -Infinity')),
        ("duplicate-threshold", "default_threshold appears twice, 0.5 then -1.0: a reviewer reads one value and a "
                                "last-wins parser applies the other",
         replace_once(base_config, '"default_threshold": 0.5,', '"default_threshold": 0.5,\n  "default_threshold": -1.0,')),
        ("string-threshold", "default_threshold is the string \"0.5\", not a number",
         replace_once(base_config, '"default_threshold": 0.5', '"default_threshold": "0.5"')),
        ("threshold-out-of-range", "default_threshold is 1.5, outside -1 to 1",
         replace_once(base_config, '"default_threshold": 0.5', '"default_threshold": 1.5')),
        ("threshold-missing", "palm_model.json has no default_threshold",
         replace_once(base_config, '  "default_threshold": 0.5,\n', '')),
        ("embedding-dim-missing", "palm_model.json has no embedding_dim, which records under the model must declare",
         replace_once(base_config, f'  "embedding_dim": {DIM},\n', '')),
    )
    for name, what, text in strict_cases:
        bundle = Bundle(f"strict-{name}", 0.5, config_text=text)
        cmd = command("register_model", bundle.register_args(), f"vault/register-strict/{name}", t(1))
        scenario(f"vault-register-model-{name}", g, f"register_model whose palm_model.json hashes correctly, but "
                 f"{what}: rejected, MODEL_INVALID (05 §8: strict JSON, a finite default_threshold from -1 to 1).",
                 vault_inputs(models=()), [deliver(t(1), cmd)],
                 {"vault": vault_expect([vault_step(0, command_result(cmd, t(1), "rejected", "MODEL_INVALID"))])},
                 {"vault": ["V1c", "V2"]})

    first = command("register_model", M1.register_args(), "vault/register-twice-1", t(1))
    second = command("register_model", M1.register_args(), "vault/register-twice-2", t(2))
    ok_reg = {"model_sha256": M1.model_sha256, "default_threshold": M1.threshold}
    scenario("vault-register-model-idempotent", g, "The same model registered twice, by two commands: idempotent per "
             "vault and model_sha256, so both are ok with the same result.",
             vault_inputs(models=()), [deliver(t(1), first), deliver(t(2), second)],
             {"vault": vault_expect([vault_step(0, command_result(first, t(1), result=ok_reg)),
                                     vault_step(1, command_result(second, t(2), result=ok_reg))])},
             {"vault": ["V1c", "V2"]})

    unknown = command("purge_everything", {"vault_id": VAULT_A}, "vault/unknown-command", t(1))
    scenario("vault-unknown-command", g, "A command the vault doesn't know, with a valid wrapper: rejected, "
             "ARGS_INVALID, so PersonalID always gets an answer (P).",
             vault_inputs(), [deliver(t(1), unknown)],
             {"vault": vault_expect([vault_step(0, command_result(unknown, t(1), "rejected", "ARGS_INVALID"))])},
             {"vault": ["V1c"]})

    e3 = make_action("vault/bad-args/enroll", "enroll")
    bad_args = command("delete_entry", {"vault_id": VAULT_A, "application_id": APP_A, "vault_key": e3.vault_key,
                                        "reason": "changed_mind"}, "vault/bad-args", t(2))
    scenario("vault-command-args-invalid", g, "An admin delete_entry whose reason isn't one of 05 §3.3's: its args "
             "fail their schema, so rejected, ARGS_INVALID, and the entry stays in matching.",
             vault_inputs(), [deliver(t(1), e3.inbox(t(1))), deliver(t(2), bad_args)],
             {"vault": vault_expect([vault_step(0, ok_enroll(e3, t(1))),
                                     vault_step(1, command_result(bad_args, t(2), "rejected", "ARGS_INVALID"))],
                                    entries=[entry(e3)])}, {"vault": ["V1c", "V1d"]})

    e4 = make_action("vault/client-delete/enroll", "enroll")
    by_client = command("delete_entry", {"vault_id": VAULT_A, "application_id": APP_A, "vault_key": e4.vault_key,
                                         "reason": "consent_withdrawn"}, "vault/client-delete", t(2), CLIENT)
    scenario("vault-delete-entry-by-identity-client", g, "A delete_entry issued by an identity_client. Connect "
             "provisions only (07 §6.2, 'Who may issue what'): rejected, ARGS_INVALID, and the entry stays in "
             "matching.", vault_inputs(), [deliver(t(1), e4.inbox(t(1))), deliver(t(2), by_client)],
             {"vault": vault_expect([vault_step(0, ok_enroll(e4, t(1))),
                                     vault_step(1, command_result(by_client, t(2), "rejected", "ARGS_INVALID"))],
                                    entries=[entry(e4)])}, {"vault": ["V1c", "V1d"]})

    base = make_action("vault/tampered/enroll", "enroll")
    tampered = with_header(base, vault_key=uk1(UAID_A, "vault/tampered/other-key"))
    scenario("vault-decrypt-failed", g, "An envelope whose header was changed after sealing passes every header "
             "check, but its AES-GCM tag fails: DECRYPT_FAILED, flagged. The result echoes the header as received.",
             vault_inputs(), [deliver(t(1), tampered.inbox(t(1)))],
             {"vault": vault_expect([vault_step(0, rejected(tampered, t(1), "DECRYPT_FAILED"))],
                                    flagged=[flagged(tampered, "DECRYPT_FAILED")])}, {"vault": ["V1c"]})

    extra = make_action("vault/recheck/enroll", "enroll", edit_header=lambda h: h.update(note="x"))
    scenario("vault-recheck-envelope-malformed", g, "An envelope with an unlisted header parameter reaches the vault "
             "(PersonalID should have refused it). The vault's own re-check: ENVELOPE_MALFORMED.",
             vault_inputs(), [deliver(t(1), extra.inbox(t(1)))],
             {"vault": vault_expect([vault_step(0, rejected(extra, t(1), "ENVELOPE_MALFORMED"))])}, {"vault": ["V1c"]})

    claimed = make_action("vault/not-owned/enroll", "enroll")
    scenario("vault-recheck-id-not-owned", g, "The inbox message names worker-b as submitter, but the action_id embeds "
             "worker-a's uaid. The vault re-runs the loop: ID_NOT_OWNED, flagged.",
             vault_inputs(), [deliver(t(1), claimed.inbox(t(1), submitter_uaid=UAID_B))],
             {"vault": vault_expect([vault_step(0, rejected(claimed, t(1), "ID_NOT_OWNED"))],
                                    flagged=[flagged(claimed, "ID_NOT_OWNED")])}, {"vault": ["V1c"]})

    inbox_id = make_action("vault/inbox-id/enroll", "enroll")
    claimed_id = uk1(UAID_A, "vault/inbox-id/claimed")
    as_claimed = dataclasses.replace(inbox_id, action_id=claimed_id)
    scenario("vault-inbox-action-id-mismatch", g, "An inbox action whose action_id isn't its envelope header's: "
             "ACTION_ID_MISMATCH, flagged (P: 07 §6.2 names no code). The result carries the message's action_id, "
             "which is the one PersonalID's ledger has; nothing is stored.",
             vault_inputs(), [deliver(t(1), dict(inbox_id.inbox(t(1)), action_id=claimed_id))],
             {"vault": vault_expect([vault_step(0, rejected(as_claimed, t(1), "ACTION_ID_MISMATCH"))],
                                    flagged=[flagged(claimed_id, "ACTION_ID_MISMATCH")])}, {"vault": ["V1c"]})

    inbox_sha = make_action("vault/inbox-sha/enroll", "enroll")
    scenario("vault-inbox-envelope-sha256-mismatch", g, "An inbox action whose envelope_sha256 isn't its envelope's: "
             "ENVELOPE_SHA256_MISMATCH, flagged (P: 07 §6.2 names no code); nothing is stored.",
             vault_inputs(), [deliver(t(1), dict(inbox_sha.inbox(t(1)), envelope_sha256=sha256_hex(b"another envelope")))],
             {"vault": vault_expect([vault_step(0, rejected(inbox_sha, t(1), "ENVELOPE_SHA256_MISMATCH"))],
                                    flagged=[flagged(inbox_sha, "ENVELOPE_SHA256_MISMATCH")])}, {"vault": ["V1c"]})

    twice = make_action("vault/dedup/enroll", "enroll")
    scenario("vault-dedup-by-action-id", g, "The same inbox action delivered twice (a re-send of a received row, or "
             "an SQS redelivery): the vault dedups by action ID and emits one result; the second delivery emits "
             "nothing (P).",
             vault_inputs(), [deliver(t(1), twice.inbox(t(1))), deliver(t(2), twice.inbox(t(1)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(twice, t(1))), vault_step(1)], entries=[entry(twice)])},
             {"vault": ["V1c"]})

    e1 = make_action("vault/key-exists/enroll-1", "enroll")
    e2 = make_action("vault/key-exists/enroll-2", "enroll", vault_key=e1.vault_key)
    scenario("vault-vault-key-exists", g, "Two enrolments for one vault key under different action IDs (slug "
             "uniqueness should have stopped the second): VAULT_KEY_EXISTS, flagged.",
             vault_inputs(), [deliver(t(1), e1.inbox(t(1))), deliver(t(2), e2.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(e1, t(1))), vault_step(1, rejected(e2, t(2), "VAULT_KEY_EXISTS"))],
                                    entries=[entry(e1)], flagged=[flagged(e2, "VAULT_KEY_EXISTS")])}, {"vault": ["V1c"]})

    em = make_action("vault/model-mismatch/enroll", "enroll")
    vm = make_action("vault/model-mismatch/verify", "verify", uaid=UAID_B, vault_key=em.vault_key,
                     record=verify_record("vault/model-mismatch/verify", model_sha256=M2.model_sha256))
    scenario("vault-model-mismatch", g, "Both models are registered; the entry was enrolled under one and the verify "
             "names the other: MODEL_MISMATCH. Re-enrolment is needed (D11).",
             vault_inputs(models=(M1, M2)), [deliver(t(1), em.inbox(t(1))), deliver(t(2), vm.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(em, t(1))), vault_step(1, rejected(vm, t(2), "MODEL_MISMATCH"))],
                                    entries=[entry(em)])}, {"vault": ["V1c", "V2"]})

    ed = make_action("vault/withdrawn/enroll", "enroll")
    dd = make_action("vault/withdrawn/delete", "delete", uaid=UAID_B, vault_key=ed.vault_key, case_id=ed.case_id)
    vd = make_action("vault/withdrawn/verify", "verify", uaid=UAID_B, vault_key=ed.vault_key)
    scenario("vault-verify-after-delete", g, "An entry is deleted (soft delete: out of matching at once, a tombstone); "
             "a later verify gets ENTRY_WITHDRAWN, its samples discarded unscored.",
             vault_inputs(), [deliver(t(1), ed.inbox(t(1))), deliver(t(2), dd.inbox(t(2))), deliver(t(3), vd.inbox(t(3)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(ed, t(1))), vault_step(1, ok_delete(dd, t(2))),
                                     vault_step(2, rejected(vd, t(3), "ENTRY_WITHDRAWN"))],
                                    entries=[entry(ed, "tombstoned")])}, {"vault": ["V1c", "V1d"]})

    ec = make_action("vault/case/enroll", "enroll")
    dc = make_action("vault/case/delete", "delete", uaid=UAID_B, vault_key=ec.vault_key, case_id=uuid4_of("vault/case/other"))
    scenario("vault-delete-case-mismatch", g, "A device delete naming a different case from the enrolment: "
             "CASE_MISMATCH, flagged, and the entry stays in matching. A guard against mistakes (D36).",
             vault_inputs(), [deliver(t(1), ec.inbox(t(1))), deliver(t(2), dc.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(ec, t(1))), vault_step(1, rejected(dc, t(2), "CASE_MISMATCH"))],
                                    entries=[entry(ec)], flagged=[flagged(dc, "CASE_MISMATCH")])}, {"vault": ["V1c", "V1d"]})

    # Labelled 'vault/retire': the envelopes below are frozen under that label (tools/frozen.json).
    rotate = command("rotate_transport_key", {"vault_id": VAULT_A, "kid": KID_A, "retired_at": t(10)}, "vault/retire", t(10))
    before = make_action("vault/retire/before", "enroll")
    after = make_action("vault/retire/after", "enroll")
    published = {"ver": 1, "type": "transport_key_published", "vault_id": VAULT_A, "kid": KID_A2, "alg": "RSA-OAEP-256",
                 "public_key": {"$type": "string"}, "signature": None, "published_at": t(10),
                 "command_id": rotate["command_id"]}
    scenario("vault-key-retired", g, "After a compromise, t1 is retired as of PersonalID's retired_at, and the vault "
             "publishes t2. An action PersonalID received before retired_at is processed normally, however late it "
             "arrives; one received at or after it is KEY_RETIRED (D35).",
             vault_inputs(), [deliver(t(10), rotate), deliver(t(11), before.inbox(t(5))), deliver(t(12), after.inbox(t(12)))],
             {"vault": vault_expect([vault_step(0, published, command_result(rotate, t(10), result={"retired_kid": KID_A,
                                                                                                    "new_kid": KID_A2})),
                                     vault_step(1, ok_enroll(before, t(11))),
                                     vault_step(2, rejected(after, t(12), "KEY_RETIRED"))],
                                    entries=[entry(before)])}, {"vault": ["V1b", "V1c"]})

    noticed = make_action("vault/flag/enroll", "enroll", uaid=UAID_B)
    notice = flag("ID_COLLISION", noticed, t(1), UAID_B, flag_id=uuid4_of("vault/flag/flag"),
                  related=uk1(UAID_A, "vault/flag/earlier"))
    scenario("vault-flag-notice-recorded", g, "A flag notice from PersonalID changes no entry and gets no reply; the "
             "vault records it for V3's report.",
             vault_inputs(), [deliver(t(1), notice)],
             {"vault": vault_expect([vault_step(0)], flagged=[flagged(noticed, "ID_COLLISION")])}, {"vault": ["V1c"]})


def results_shape() -> None:
    g = "results-shape"
    t = minute
    e = make_action("shape/left/enroll", "enroll")
    v = make_action("shape/left/verify", "verify", uaid=UAID_B, vault_key=e.vault_key)
    scenario("results-left-entry-left-samples", g, "A left-hand entry, then a verify of left samples. The enrol result "
             "reports its hand and templates stored; the verify result has decision, score, the threshold applied "
             "(the registered model's default, 0.5) and model_sha256. Any pairs each carry a score. How the matcher "
             "reaches the score and decision is V2's, not checked here (D48); V1c's stub reports the registered "
             "default as the threshold.",
             vault_inputs(), [deliver(t(1), e.inbox(t(1))), deliver(t(2), v.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(e, t(1))), vault_step(1, ok_verify(v, t(2), M1.threshold))],
                                    entries=[entry(e)])}, {"vault": ["V1c"]})
    e2 = make_action("shape/right/enroll", "enroll")
    v2 = make_action("shape/right/verify", "verify", uaid=UAID_B, vault_key=e2.vault_key,
                     record=verify_record("shape/right/verify", hands=("right", "right")))
    scenario("results-left-entry-right-samples", g, "A left-hand entry, then a verify of right samples only: "
             "HAND_MISMATCH, samples discarded unscored (V2's matcher compares hands).",
             vault_inputs(), [deliver(t(1), e2.inbox(t(1))), deliver(t(2), v2.inbox(t(2)))],
             {"vault": vault_expect([vault_step(0, ok_enroll(e2, t(1))), vault_step(1, rejected(v2, t(2), "HAND_MISMATCH"))],
                                    entries=[entry(e2)])}, {"vault": ["V1c", "V2"]})


# --------------------------------------------------------------------------------------------
# Output


def test_keys_doc() -> dict:
    pkcs8 = FROZEN.private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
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
    for build in (ids, envelopes, header_rules, records, metadata, model_configs, manifests, configs, messages, results,
                  validation_loop, out_of_order, vault_checks, results_shape):
        build()
    files, index = {}, []
    for v in OUT:
        path = f"{v['kind']}/{v['group']}/{v['id']}.json"
        if path in files:
            raise ValueError(f"duplicate vector id {v['id']}")
        files[path] = dump(v)
        entry_ = {"id": v["id"], "kind": v["kind"], "group": v["group"], "parties": list(v["expect"])}
        if "requires" in v:
            entry_["requires"] = v["requires"]
        entry_["path"] = path
        index.append(entry_)
    index.sort(key=lambda e: (e["kind"], e["group"], e["id"]))
    files["index.json"] = dump({
        "description": "Every test vector, with its kind, its parties and, for a scenario, the units each party "
                       "needs. Generated by tools/generate_vectors.py. A runner refuses a format_version it doesn't "
                       "know (vectors/README.md).",
        "format_version": FORMAT_VERSION,
        "count": len(index), "vectors": index,
    })
    files["test-keys.json"] = dump(test_keys_doc())
    return files


def main() -> int:
    global FROZEN
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare with vectors/ and frozen.json instead of writing")
    mode.add_argument("--freeze", action="store_true", help="freeze new envelopes and drop unused frozen values")
    mode.add_argument("--refreeze", nargs="+", metavar="LABEL", help="re-encrypt and re-pin these envelopes")
    mode.add_argument("--new-test-key", action="store_true", help="a new test key: every envelope changes")
    args = ap.parse_args()

    try:
        FROZEN = Frozen(freeze=args.freeze, refreeze=set(args.refreeze or ()), new_test_key=args.new_test_key)
        files = render()
        FROZEN.finish()
    except FrozenError as e:
        print(f"frozen values:\n{e}", file=sys.stderr)
        return 1
    existing = {str(p.relative_to(VECTORS)): p for p in VECTORS.rglob("*.json")} if VECTORS.exists() else {}

    if args.check:
        stale = sorted(set(existing) - set(files))
        changed = sorted(p for p, text in files.items() if p not in existing or existing[p].read_text("utf-8") != text)
        for p in stale:
            print(f"not generated: vectors/{p}")
        for p in changed:
            print(f"differs: vectors/{p}")
        return 1 if stale or changed else 0

    if FROZEN.writes:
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
