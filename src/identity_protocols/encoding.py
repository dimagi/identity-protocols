"""Strict JSON and canonical base64url (schemas/README.md, "Rules every validator and parser must
follow").

Parse every protocol document and queue message with ``loads`` before checking it: a schema can't see a
duplicate key, NaN, nesting depth, a lone surrogate or NUL. The functions in this library that take
bytes call it themselves.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re

from .resources import limits

_BASE64URL = re.compile(r"[A-Za-z0-9_-]*\Z")
_UTF8_BOM = b"\xef\xbb\xbf"


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen[key] = value
    return seen


def _no_constants(name):
    raise ValueError("NaN and Infinity aren't JSON")


def _finite(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("a number too large to be finite")
    return value


def _too_deep(text: str, max_depth: int) -> bool:
    """Whether arrays and objects nest deeper than max_depth, the outermost counting as 1. One linear pass
    that skips strings, so no parser recurses on hostile input."""
    depth = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                return True
        elif char in "]}":
            depth -= 1
    return False


def _require_storable_text(value) -> None:
    """Refuse a string, key or value, that a store can't hold as text: one holding a lone surrogate (an
    escape such as \\ud800 makes one) or NUL (U+0000). PostgreSQL can't store NUL in text or jsonb, so
    the write would fail; with default logging settings, it also logs the failed statement, which can
    carry the values. The nesting bound keeps this walk shallow."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("a lone surrogate") from None
        if "\x00" in value:
            raise ValueError("a NUL character")
    elif isinstance(value, dict):
        for key, item in value.items():
            _require_storable_text(key)
            _require_storable_text(item)
    elif isinstance(value, list):
        for item in value:
            _require_storable_text(item)


def loads(data: bytes | str):
    """Parse JSON strictly: no duplicate key at any level; no NaN, Infinity or number too large to be
    finite; at most limits.json's json_max_depth levels of nesting; no lone surrogate or NUL in a string
    or key; and bytes must be UTF-8 with no byte-order mark. Integers stay ``int`` and anything with a
    fraction or exponent is a ``float``, so ``1.0`` is never an integer.

    To keep a document in a jsonb column, store the value this returns, never the original text: it
    reads a number such as ``1e-16384`` as 0.0, but jsonb refuses that text.

    Raises ``ValueError``, whose message names the problem and never quotes the input."""
    if isinstance(data, bytes):
        if data.startswith(_UTF8_BOM):
            raise ValueError("byte-order mark")
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("not UTF-8") from None
    if _too_deep(data, limits()["json_max_depth"]):
        raise ValueError("too deeply nested")
    try:
        value = json.loads(data, object_pairs_hook=_no_duplicates, parse_constant=_no_constants, parse_float=_finite)
    except json.JSONDecodeError:
        raise ValueError("not JSON") from None
    except RecursionError:  # a backstop: the nesting bound comes first
        raise ValueError("too deeply nested") from None
    _require_storable_text(value)
    return value


def is_json_integer(value) -> bool:
    """An integer token: an ``int``, never a ``bool`` or a ``float`` such as 1.0."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_json_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def dumps_compact(value) -> str:
    """JSON with no whitespace and ASCII escapes, as the library writes headers."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256_hex(data: bytes) -> str:
    """SHA-256 as 64 lowercase hex characters (05 §1.1)."""
    return hashlib.sha256(data).hexdigest()


def b64url_encode(data: bytes) -> str:
    """Base64url without padding (05 conventions)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode canonical base64url without padding. A lenient decoder ignores the last character's unused
    bits, so one byte string would have several encodings; this refuses all but the canonical one.

    Raises ``ValueError``."""
    if not isinstance(text, str) or not _BASE64URL.match(text) or len(text) % 4 == 1:
        raise ValueError("not base64url without padding")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except binascii.Error:
        raise ValueError("not base64url") from None
    if b64url_encode(raw) != text:
        raise ValueError("non-canonical base64url")
    return raw
