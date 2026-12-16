"""The codes this library refuses with, and the one exception that carries them."""

from __future__ import annotations

import enum


class Code(enum.StrEnum):
    """Every code this library raises. Each is in constants/codes.json (a test checks); a caller compares
    ``error.code`` with these rather than with its own copies of the strings."""

    # The ID loop (05 §1.3)
    ID_MALFORMED = "ID_MALFORMED"
    ID_SCHEME_UNKNOWN = "ID_SCHEME_UNKNOWN"
    ID_NOT_OWNED = "ID_NOT_OWNED"
    # The envelope (05 §2; the header stages' x-code)
    ENVELOPE_TOO_LARGE = "ENVELOPE_TOO_LARGE"
    ENVELOPE_MALFORMED = "ENVELOPE_MALFORMED"
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    UNSUPPORTED_TYPE = "UNSUPPORTED_TYPE"
    ATTACHMENTS_NOT_SUPPORTED = "ATTACHMENTS_NOT_SUPPORTED"
    CONTEXT_INVALID = "CONTEXT_INVALID"
    CONSENT_REF_INVALID = "CONSENT_REF_INVALID"
    DECRYPT_FAILED = "DECRYPT_FAILED"
    # Sealed records (05 §3)
    RECORD_INVALID = "RECORD_INVALID"
    # Metadata (05 §4)
    META_MISSING = "META_MISSING"
    META_TOO_LARGE = "META_TOO_LARGE"
    META_INVALID = "META_INVALID"
    META_MISMATCH = "META_MISMATCH"
    # Models and bundles (05 §8)
    MANIFEST_INVALID = "MANIFEST_INVALID"
    BUNDLE_SHA256_MISMATCH = "BUNDLE_SHA256_MISMATCH"
    FILE_MISSING = "FILE_MISSING"
    FILE_SHA256_MISMATCH = "FILE_SHA256_MISMATCH"
    FILE_SIZE_MISMATCH = "FILE_SIZE_MISMATCH"
    MODEL_SHA256_MISMATCH = "MODEL_SHA256_MISMATCH"
    REQUIRES_UNMET = "REQUIRES_UNMET"
    MODEL_INVALID = "MODEL_INVALID"
    ARGS_INVALID = "ARGS_INVALID"
    # Queue messages (07 §6.2-§6.4)
    MESSAGE_INVALID = "MESSAGE_INVALID"
    ACTION_ID_MISMATCH = "ACTION_ID_MISMATCH"
    ENVELOPE_SHA256_MISMATCH = "ENVELOPE_SHA256_MISMATCH"
    KID_VAULT_MISMATCH = "KID_VAULT_MISMATCH"


class ProtocolError(Exception):
    """A refusal, with the protocol's code.

    The message is the code alone (an ``IdError`` adds its step), so the exception's text carries nothing
    of the input. Its traceback's frames still hold the input as local variables, so an error reporter
    such as Sentry must strip them (08 §7). Code that raises it while handling another exception, which
    may quote the input, raises it ``from None``.
    """

    def __init__(self, code: Code | str):
        self.code = Code(code)  # an unknown code is a programming error: ValueError
        super().__init__(self.code.value)


class IdError(ProtocolError):
    """A refusal from the ID loop, with the loop step that refused (05 §1.3)."""

    def __init__(self, code: Code | str, step: int):
        super().__init__(code)
        self.step = step

    def __str__(self) -> str:
        return f"{self.code} (step {self.step})"
