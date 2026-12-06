"""Password rules, the validated request and the data files.

``rules()`` is the rule set (alphabets, defaults, limits). ``generate()`` takes
the request a caller would make (all optional), checks it against the rules and
returns the passwords with their entropy. ``_reference`` holds the generator
itself, as a standalone standard-library file that ``snippets()`` also hands out
as text.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import _reference as reference

_DATA = Path(__file__).resolve().parent / "_data"


class PasswordRuleError(ValueError):
    """A request outside the rules; ``field`` names the offending parameter."""

    def __init__(self, field: str, message: str):
        super().__init__(f"{field}: {message}")
        self.field = field
        self.message = message


def rules() -> dict:
    """The rule set: alphabets, defaults and limits (a fresh dict each call)."""
    return json.loads((_DATA / "rules.json").read_text(encoding="utf-8"))


def snippets() -> dict:
    """The reference implementations, as source text keyed by language."""
    return {
        "javascript": (_DATA / "reference.javascript").read_text(encoding="utf-8"),
        "python": Path(reference.__file__).read_text(encoding="utf-8"),
    }


def _integer(value, field: str, limits: dict) -> int:
    if value is None:
        return limits["default"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise PasswordRuleError(field, "must be a whole number")
    if not limits["min"] <= value <= limits["max"]:
        raise PasswordRuleError(field, f"must be {limits['min']} to {limits['max']}")
    return value


def generate(
    length: int | None = None,
    count: int | None = None,
    classes: list | None = None,
    allowed_symbols: str | None = None,
    avoid_lookalikes: bool | None = None,
) -> dict:
    """Random passwords under the rules; ``None`` means the rule set's default.

    Returns ``{"passwords", "entropy_bits", "length", "count", "classes"}``.
    Every enabled class appears at least once in each password. Raises
    :class:`PasswordRuleError` for a request outside the rules.
    """
    rule_set = rules()
    names = [c["name"] for c in rule_set["classes"]]
    length = _integer(length, "length", rule_set["length"])
    count = _integer(count, "count", rule_set["count"])
    if classes is None:
        classes = [c["name"] for c in rule_set["classes"] if c["default"]]
    if isinstance(classes, str) or not classes or any(c not in names for c in classes):
        raise PasswordRuleError("classes", f"use one or more of {', '.join(names)}")
    options = {name: name in classes for name in names}
    if allowed_symbols is not None:
        options["allowed_symbols"] = allowed_symbols
    options["avoid_look_alike"] = (
        rule_set["look_alike"]["default"]
        if avoid_lookalikes is None
        else bool(avoid_lookalikes)
    )
    alphabets = reference.class_alphabets(**options)
    if len(alphabets) < len(set(classes)):
        # A class left with no character (e.g. symbols with none allowed)
        # cannot appear "at least once"; say so instead of dropping it.
        raise PasswordRuleError(
            "allowed_symbols", f"give at least one of {rule_set['symbols_allowed']}"
        )
    return {
        "passwords": [
            reference.generate_password(length, **options) for _ in range(count)
        ],
        "entropy_bits": round(reference.entropy_bits(alphabets, length), 1),
        "length": length,
        "count": count,
        "classes": [name for name in names if name in classes],
    }
