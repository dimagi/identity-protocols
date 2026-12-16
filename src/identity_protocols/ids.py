"""The pluggable ID-scheme loop (05 §1.2-§1.3; D5a): parse, find the scheme, gather its inputs from the
submission context, then confirm or reject.

Nothing outside this loop may parse an ID. A scheme has a name and three methods: ``parse`` (the body's
slug and fields), ``inputs`` (what it needs from the submission context) and ``check``. Adding one
changes neither the loop nor the protocol version. Register it on a registry of your own and pass that
registry to every call; ``DEFAULT_REGISTRY`` holds only the built-in schemes and can't be changed:

    registry = default_registry()  # a new registry, with uk-1
    registry.register(MyScheme())
    check_id(id_, role, context, allowed_schemes, registry)

Steps 1-5 are here. Step 6, global slug uniqueness for an ID being created and lookup by the full ID
for a vault key being referenced, needs the caller's ledger or vault, so it is the caller's.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from .actions import ActionType
from .errors import Code, IdError

MAX_LENGTH = 64
_STEP1 = re.compile(r"[a-z]{1,8}-[0-9]{1,3}-[!-~]+\Z")
_SCHEME_NAME = re.compile(r"[a-z]{1,8}-[0-9]{1,3}\Z")


class Role(enum.Enum):
    """Where an ID appears, which decides how it is checked (05 §1.3)."""

    ACTION_ID = "action_id"
    VAULT_KEY_CREATED = "vault_key_created"  # on enroll
    VAULT_KEY_REFERENCED = "vault_key_referenced"  # on verify and delete: no ownership check

    @classmethod
    def for_vault_key(cls, action_type: str) -> Role:
        """The vault key's role in an action of this type. Raises ``ValueError`` for anything but the three
        action types, so a typo such as 'enrol' can't skip the ownership check."""
        return _VAULT_KEY_ROLES[ActionType(action_type)]


_VAULT_KEY_ROLES = {
    ActionType.ENROLL: Role.VAULT_KEY_CREATED,
    ActionType.VERIFY: Role.VAULT_KEY_REFERENCED,
    ActionType.DELETE: Role.VAULT_KEY_REFERENCED,
}


@dataclass(frozen=True)
class SubmissionContext:
    """What the submission says about who sent it. PersonalID knows the submitter from its own
    authentication; the vault takes it from the inbox message (05 §1.3)."""

    submitter_uaid: str
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedId:
    id: str
    scheme: str
    slug: str
    fields: Mapping[str, str]


class Scheme(Protocol):
    """An ID scheme. ``name`` is its token, such as 'uk-1'."""

    name: str

    def parse(self, body: str) -> tuple[str, Mapping[str, str]]:
        """The body's slug and fields. Raise ``ValueError`` if the body is malformed."""

    def inputs(self, parsed: ParsedId, role: Role, context: SubmissionContext) -> Mapping[str, Any]:
        """What ``check`` needs from the submission context for this role."""

    def check(self, parsed: ParsedId, inputs: Mapping[str, Any]) -> bool:
        """Whether the ID may be used. False is ID_NOT_OWNED, flagged. Fail closed: when the inputs
        don't settle it, answer False."""


class Uk1:
    """``uk-1-<uaid>-<uuid4>`` (05 §1.2). The slug is the UUID. An action ID, and a vault key being
    created, must embed the submitter's uaid; a referenced vault key is any member's to use."""

    name = "uk-1"
    _BODY = re.compile(
        r"(?P<uaid>[0-9a-hjkmnp-tv-z]{10})-"
        r"(?P<uuid>[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\Z"
    )

    def parse(self, body: str) -> tuple[str, Mapping[str, str]]:
        match = self._BODY.match(body)
        if not match:
            raise ValueError("not a uk-1 body")
        return match["uuid"], {"uaid": match["uaid"], "uuid": match["uuid"]}

    def inputs(self, parsed: ParsedId, role: Role, context: SubmissionContext) -> Mapping[str, Any]:
        if role is Role.VAULT_KEY_REFERENCED:
            return {"owner_check": False}
        return {"owner_check": True, "owner_uaid": context.submitter_uaid}

    def check(self, parsed: ParsedId, inputs: Mapping[str, Any]) -> bool:
        if inputs.get("owner_check") is False:
            return True
        return "owner_uaid" in inputs and parsed.fields["uaid"] == inputs["owner_uaid"]


class SchemeRegistry:
    """The schemes the loop knows. Each Application further limits them by its ``id_schemes``."""

    def __init__(self, schemes: Collection[Scheme] = (), *, frozen: bool = False):
        self._schemes: dict[str, Scheme] = {}
        for scheme in schemes:
            self.register(scheme)
        self._frozen = frozen

    def register(self, scheme: Scheme) -> None:
        if getattr(self, "_frozen", False):
            raise RuntimeError("this registry can't change: register on default_registry() instead")
        if not _SCHEME_NAME.match(scheme.name):
            raise ValueError(f"not a scheme token: {scheme.name!r}")
        if scheme.name in self._schemes:
            raise ValueError(f"scheme {scheme.name} is already registered")
        self._schemes[scheme.name] = scheme

    def get(self, name: str) -> Scheme | None:
        return self._schemes.get(name)

    def names(self) -> frozenset[str]:
        return frozenset(self._schemes)


def default_registry() -> SchemeRegistry:
    """A new registry holding the built-in schemes (uk-1), which the caller may add to."""
    return SchemeRegistry([Uk1()])


DEFAULT_REGISTRY = SchemeRegistry([Uk1()], frozen=True)


def passes_step1(id_: str) -> bool:
    """Step 1: printable ASCII without spaces, at most 64 characters, a scheme token present."""
    return isinstance(id_, str) and id_.isascii() and len(id_) <= MAX_LENGTH and bool(_STEP1.match(id_))


def _parse(id_: str, allowed_schemes: Collection[str], registry: SchemeRegistry | None) -> tuple[ParsedId, Scheme]:
    if isinstance(allowed_schemes, str):
        raise TypeError("allowed_schemes is a collection of scheme tokens, not one string")
    registry = DEFAULT_REGISTRY if registry is None else registry
    if not passes_step1(id_):
        raise IdError(Code.ID_MALFORMED, 1)
    name, version, body = id_.split("-", 2)
    scheme_name = f"{name}-{version}"
    scheme = registry.get(scheme_name)
    if scheme is None or scheme_name not in allowed_schemes:
        raise IdError(Code.ID_SCHEME_UNKNOWN, 2)
    try:
        slug, fields = scheme.parse(body)
    except ValueError:
        raise IdError(Code.ID_MALFORMED, 3) from None
    return ParsedId(id_, scheme_name, slug, dict(fields)), scheme


def parse_id(id_: str, allowed_schemes: Collection[str], registry: SchemeRegistry | None = None) -> ParsedId:
    """Steps 1-3: syntax, a scheme that is registered and allowed, and the scheme's parse.

    Raises ``IdError``: ID_MALFORMED (step 1 or 3) or ID_SCHEME_UNKNOWN (step 2); and ``TypeError`` for a
    string passed as ``allowed_schemes``."""
    return _parse(id_, allowed_schemes, registry)[0]


def check_id(id_: str, role: Role, context: SubmissionContext, allowed_schemes: Collection[str],
             registry: SchemeRegistry | None = None) -> ParsedId:
    """Steps 1-5: parse, then the scheme's inputs and check for this role.

    Raises ``IdError``: the codes of ``parse_id``, or ID_NOT_OWNED (step 5, flagged)."""
    parsed, scheme = _parse(id_, allowed_schemes, registry)
    if not scheme.check(parsed, scheme.inputs(parsed, role, context)):
        raise IdError(Code.ID_NOT_OWNED, 5)
    return parsed
