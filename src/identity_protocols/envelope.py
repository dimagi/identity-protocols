"""Envelopes: JWE compact serialization with RSA-OAEP-256 and A256GCM (05 §2).

The steps follow 07 §3.3. ``parse_header`` is steps 5 and 6. The caller then checks replay,
membership and the ID loop (steps 7-9), and ``check_context`` is step 10. ``open_envelope`` parses,
then unwraps the content key through the caller's callback and decrypts. The library holds no key
(D50; review B1.8): the vault's ``local`` and ``kms`` providers supply the callback.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .encoding import b64url_decode, b64url_encode, dumps_compact, loads, sha256_hex
from .errors import Code, ProtocolError
from .resources import limits
from .schemas import CONTEXT_STEP, PARSE_STEP, first_failing_stage

TRANSPORT_KEY_BITS = 3072  # RSA_3072 (05 §5)
ENCRYPTED_KEY_BYTES = TRANSPORT_KEY_BITS // 8  # an RSA-OAEP ciphertext is the modulus's length
CEK_BYTES, IV_BYTES, TAG_BYTES = 32, 12, 16  # A256GCM, a 96-bit IV, a 128-bit tag

# RSAES-OAEP with SHA-256, MGF1-SHA-256 and an empty label: KMS's RSAES_OAEP_SHA_256. Set explicitly,
# never left to a provider's default, which uses MGF1-SHA-1 on the JVM and Android (SP1 finding 1).
OAEP_SHA_256 = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class UnwrapError(Exception):
    """Raised by an unwrap callback when its key can't unwrap the content key: KMS's
    InvalidCiphertextException, or an OAEP failure with a local key. ``open_envelope`` answers it with
    DECRYPT_FAILED. Any other exception, such as a KMS throttle or a network error, propagates, so the
    caller can retry rather than reject."""


Unwrap = Callable[[str, bytes], bytes]
"""An unwrap callback: (kid, the 384-byte encrypted key) -> the 32-byte content key, as any bytes-like
value. It is only called with a well-formed block."""


def envelope_sha256(compact: str) -> str:
    """The envelope digest (05 §2): SHA-256 of the compact serialization's ASCII bytes."""
    return sha256_hex(compact.encode("ascii"))


@dataclass(frozen=True)
class Envelope:
    """A parsed envelope: its protected header and its four other parts. Its repr shows the header's
    routing fields only, never the parts."""

    compact: str = field(repr=False)
    header: dict
    encrypted_key: bytes = field(repr=False)
    iv: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)
    tag: bytes = field(repr=False)

    @property
    def protected(self) -> str:
        """The protected header as sent: AES-GCM's additional data is its ASCII bytes."""
        return self.compact.split(".", 1)[0]

    @property
    def sha256(self) -> str:
        """The envelope digest (05 §2), used for idempotency."""
        return envelope_sha256(self.compact)

    @property
    def type(self) -> str:
        return self.header["type"]

    @property
    def kid(self) -> str:
        return self.header["kid"]

    @property
    def action_id(self) -> str:
        return self.header["action_id"]

    @property
    def vault_key(self) -> str:
        return self.header["vault_key"]


@dataclass(frozen=True)
class Opened:
    """An opened envelope. Its repr never shows the plaintext, which holds templates."""

    envelope: Envelope
    plaintext: bytes = field(repr=False)

    @property
    def header(self) -> dict:
        return self.envelope.header


def _raise_first_failing_stage(header: Mapping, step: int | None = None) -> None:
    stage = first_failing_stage(header, step)
    if stage:
        raise ProtocolError(stage.code)


def parse_header(compact: str) -> Envelope:
    """07 §3.3 steps 5 and 6: the size cap, the compact form, strict JSON, then the header's step-6
    stages in order (schemas/README.md). Context values aren't checked: see ``check_context``.

    Raises ``ProtocolError``: ENVELOPE_TOO_LARGE, ENVELOPE_MALFORMED, UNSUPPORTED_VERSION,
    UNSUPPORTED_TYPE or ATTACHMENTS_NOT_SUPPORTED."""
    if not isinstance(compact, str):
        raise ProtocolError(Code.ENVELOPE_MALFORMED)
    if len(compact) > limits()["envelope_max_chars"]:
        raise ProtocolError(Code.ENVELOPE_TOO_LARGE)
    if not compact.isascii():
        raise ProtocolError(Code.ENVELOPE_MALFORMED)
    parts = compact.split(".")
    if len(parts) != 5:
        raise ProtocolError(Code.ENVELOPE_MALFORMED)
    try:
        protected, encrypted_key, iv, ciphertext, tag = (b64url_decode(p) for p in parts)
        header = loads(protected)
    except ValueError:
        raise ProtocolError(Code.ENVELOPE_MALFORMED) from None
    if not isinstance(header, dict):
        raise ProtocolError(Code.ENVELOPE_MALFORMED)
    _raise_first_failing_stage(header, PARSE_STEP)
    return Envelope(compact, header, encrypted_key, iv, ciphertext, tag)


def check_context(header: Mapping) -> None:
    """07 §3.3 step 10, on a header ``parse_header`` accepted: context's values, then consent_ref.

    Raises ``ProtocolError``: CONTEXT_INVALID or CONSENT_REF_INVALID."""
    _raise_first_failing_stage(header, CONTEXT_STEP)


def open_envelope(compact: str, unwrap: Unwrap) -> Opened:
    """Parse the header (steps 5-6), check the parts' lengths, unwrap the content key through
    ``unwrap(kid, encrypted_key)``, and decrypt with A256GCM, the additional data being the protected
    header's base64url ASCII as sent. Context values aren't checked here: call ``check_context`` in its
    turn.

    The callback is called only with a 384-byte encrypted key, a 12-byte IV and a 16-byte tag beside it:
    any other length can't decrypt, and is refused without calling it.

    Raises ``ProtocolError``: ``parse_header``'s codes, or DECRYPT_FAILED when a part has the wrong
    length, the callback raises ``UnwrapError``, the content key isn't 32 bytes, or the tag fails.
    ``TypeError`` when the callback returns something that isn't bytes-like: a bug in the callback, so
    the action can be retried once it's fixed. Any other exception from the callback propagates."""
    envelope = parse_header(compact)
    if (len(envelope.encrypted_key), len(envelope.iv), len(envelope.tag)) != (ENCRYPTED_KEY_BYTES, IV_BYTES,
                                                                              TAG_BYTES):
        raise ProtocolError(Code.DECRYPT_FAILED)
    try:
        returned = unwrap(envelope.kid, envelope.encrypted_key)
    except UnwrapError:
        raise ProtocolError(Code.DECRYPT_FAILED) from None
    try:
        cek = bytes(memoryview(returned))
    except TypeError:
        raise TypeError("an unwrap callback returns the content key as bytes") from None
    if len(cek) != CEK_BYTES:
        raise ProtocolError(Code.DECRYPT_FAILED)
    try:
        plaintext = AESGCM(cek).decrypt(envelope.iv, envelope.ciphertext + envelope.tag,
                                        envelope.protected.encode("ascii"))
    except InvalidTag:
        raise ProtocolError(Code.DECRYPT_FAILED) from None
    return Opened(envelope, plaintext)


def seal(header: Mapping, plaintext: bytes, public_key: rsa.RSAPublicKey | bytes) -> str:
    """Seal a record under a transport public key (RSA-3072, or its SubjectPublicKeyInfo DER), with a
    fresh random content key and IV.

    The header's JSON must pass the strict parser, and the header every header stage, in
    ``parse_header``'s order, so ``parse_header`` and ``check_context`` accept what this seals. The ID
    loop, the kid and the application_id are still the receiver's to check.

    Raises ``ProtocolError``: ENVELOPE_MALFORMED for a header the strict parser would refuse, such as
    one holding NUL, a lone surrogate or NaN; then the first failing stage's code, or
    ENVELOPE_TOO_LARGE. ``ValueError`` for a key that isn't RSA-3072."""
    try:
        header_json = dumps_compact(dict(header))
        loads(header_json)
    except ValueError:
        raise ProtocolError(Code.ENVELOPE_MALFORMED) from None
    _raise_first_failing_stage(header)
    key = load_der_public_key(public_key) if isinstance(public_key, (bytes, bytearray)) else public_key
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != TRANSPORT_KEY_BITS:
        raise ValueError("a transport key is RSA-3072")
    cek, iv = os.urandom(CEK_BYTES), os.urandom(IV_BYTES)
    compact = _seal_with(b64url_encode(header_json.encode("ascii")), plaintext, cek=cek, iv=iv,
                         encrypted_key=key.encrypt(cek, OAEP_SHA_256))
    if len(compact) > limits()["envelope_max_chars"]:
        raise ProtocolError(Code.ENVELOPE_TOO_LARGE)
    return compact


def _seal_with(protected: str, plaintext: bytes, *, cek: bytes, iv: bytes, encrypted_key: bytes) -> str:
    """For the seal vectors only, which pin this deterministic layer under ``seal``: A256GCM over the
    plaintext, with the protected header's ASCII as additional data, then the compact form. It checks
    nothing, and AES-GCM is broken if a content key and IV pair is ever used twice. Use ``seal``."""
    sealed = AESGCM(cek).encrypt(iv, plaintext, protected.encode("ascii"))
    return ".".join((protected, b64url_encode(encrypted_key), b64url_encode(iv),
                     b64url_encode(sealed[:-TAG_BYTES]), b64url_encode(sealed[-TAG_BYTES:])))
