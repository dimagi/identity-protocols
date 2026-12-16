"""The action types, defined once (05 §2; common.schema.json's action_type, which a test checks)."""

from __future__ import annotations

import enum


class ActionType(enum.StrEnum):
    """An action's type. ``ActionType(value)`` raises ``ValueError`` for anything else, such as the
    spelling 'enrol'."""

    ENROLL = "enroll"
    VERIFY = "verify"
    DELETE = "delete"
