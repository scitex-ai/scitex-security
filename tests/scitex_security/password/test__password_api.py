"""Properties of the password generator, run with the real random source.

Nothing here asserts on a specific generated value: only on what must hold for
every password (length, alphabet, class coverage) and on the rule checks.
"""

from __future__ import annotations

import math
import re

import pytest

from scitex_security.password import (
    PasswordRuleError,
    class_alphabets,
    entropy_bits,
    generate,
    generate_password,
    rules,
    snippets,
)

RULES = rules()
CLASSES = {c["name"]: c["alphabet"] for c in RULES["classes"]}


def test_default_request_follows_the_rule_set_defaults():
    # Arrange
    expected = (RULES["length"]["default"], RULES["count"]["default"])
    # Act
    result = generate()
    # Assert
    assert (result["length"], result["count"]) == expected


def test_each_password_has_the_asked_length():
    # Arrange
    length = 41
    # Act
    result = generate(length=length, count=5)
    # Assert
    assert {len(p) for p in result["passwords"]} == {length}


def test_count_passwords_are_returned():
    # Arrange
    count = 7
    # Act
    result = generate(count=count)
    # Assert
    assert len(result["passwords"]) == count


def test_every_enabled_class_appears_in_every_password():
    # Arrange
    result = generate(length=8, count=10)
    # Act
    covered = [
        all(any(ch in CLASSES[name] for ch in p) for name in result["classes"])
        for p in result["passwords"]
    ]
    # Assert
    assert all(covered)


def test_characters_stay_inside_the_enabled_classes():
    # Arrange
    result = generate(count=10, classes=["lower", "digits"])
    allowed = set(CLASSES["lower"] + CLASSES["digits"])
    # Act
    outside = [ch for p in result["passwords"] for ch in p if ch not in allowed]
    # Assert
    assert outside == []


def test_allowed_symbols_restrict_the_symbol_class():
    # Arrange
    result = generate(count=10, classes=["symbols"], allowed_symbols="-_")
    # Act
    seen = {ch for p in result["passwords"] for ch in p}
    # Assert
    assert seen <= set("-_")


def test_avoid_lookalikes_removes_every_look_alike_character():
    # Arrange
    look_alike = set(RULES["look_alike"]["characters"])
    result = generate(count=10, avoid_lookalikes=True)
    # Act
    found = [ch for p in result["passwords"] for ch in p if ch in look_alike]
    # Assert
    assert found == []


def test_two_calls_do_not_return_the_same_passwords():
    # Arrange
    first = generate(count=10)["passwords"]
    # Act
    second = generate(count=10)["passwords"]
    # Assert
    assert first != second


@pytest.mark.parametrize("bound", ["min", "max"])
def test_length_limits_are_inclusive(bound):
    # Arrange
    length = RULES["length"][bound]
    # Act
    result = generate(length=length)
    # Assert
    assert len(result["passwords"][0]) == length


def _refused_field(call, *args, **request):
    """The field a refused request names, or None when it was accepted."""
    try:
        call(*args, **request)
    except (PasswordRuleError, ValueError) as exc:
        return getattr(exc, "field", "value")
    return None


@pytest.mark.parametrize(
    "field, value",
    [
        ("length", 7),
        ("length", 129),
        ("count", 0),
        ("count", 11),
        ("length", "9"),
        ("length", True),
    ],
)
def test_out_of_range_numbers_name_the_field(field, value):
    # Arrange
    request = {field: value}
    # Act
    refused = _refused_field(generate, **request)
    # Assert
    assert refused == field


@pytest.mark.parametrize("classes", [[], ["nope"], ["lower", "nope"], "lower"])
def test_bad_classes_are_refused(classes):
    # Arrange
    request = {"classes": classes}
    # Act
    refused = _refused_field(generate, **request)
    # Assert
    assert refused == "classes"


def test_symbols_class_without_any_allowed_symbol_is_refused():
    # Arrange
    request = {"classes": ["symbols"], "allowed_symbols": "abc"}
    # Act
    refused = _refused_field(generate, **request)
    # Assert
    assert refused == "allowed_symbols"


def test_rule_errors_are_value_errors():
    # Arrange
    error = PasswordRuleError("length", "must be 8 to 128")
    # Act
    is_value_error = isinstance(error, ValueError)
    # Assert
    assert is_value_error


def test_rules_returns_a_fresh_dict_each_call():
    # Arrange
    rules()["length"]["max"] = 1
    # Act
    again = rules()["length"]["max"]
    # Assert
    assert again == RULES["length"]["max"]


def test_generate_password_refuses_an_unusable_class_set():
    # Arrange
    none_enabled = dict(lower=False, upper=False, digits=False, symbols=False)
    # Act
    refused = _refused_field(generate_password, 16, **none_enabled)
    # Assert
    assert refused == "value"


def test_entropy_of_one_class_is_length_times_log2_alphabet():
    # Arrange
    alphabets = class_alphabets(upper=False, digits=False, symbols=False)
    # Act
    bits = entropy_bits(alphabets, 20)
    # Assert
    assert bits == pytest.approx(20 * math.log2(26))


def test_entropy_is_below_the_unconstrained_bound():
    # Arrange
    alphabets = class_alphabets()
    pool = sum(len(a) for a in alphabets)
    # Act
    bits = entropy_bits(alphabets, 12)
    # Assert
    assert bits < 12 * math.log2(pool)


def test_reported_entropy_is_the_rounded_reference_value():
    # Arrange
    expected = round(entropy_bits(class_alphabets(), 24), 1)
    # Act
    result = generate(length=24)
    # Assert
    assert result["entropy_bits"] == expected


def _js_constant(source, name):
    literal = re.search(rf"^const {name} = (.+);$", source, re.M).group(1)
    if literal.startswith('"'):
        return literal[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return int(literal)


def test_python_snippet_constants_match_the_rule_set():
    # Arrange
    scope: dict = {}
    exec(compile(snippets()["python"], "reference.py", "exec"), scope)  # noqa: S102
    expected = (
        CLASSES["lower"],
        CLASSES["upper"],
        CLASSES["digits"],
        CLASSES["symbols"],
        RULES["symbols_allowed"],
        RULES["look_alike"]["characters"],
        tuple(RULES["length"][k] for k in ("default", "min", "max")),
    )
    # Act
    actual = (
        scope["LOWER"],
        scope["UPPER"],
        scope["DIGITS"],
        scope["SYMBOLS"],
        scope["SYMBOLS_ALLOWED"],
        scope["LOOK_ALIKE"],
        (scope["LENGTH_DEFAULT"], scope["LENGTH_MIN"], scope["LENGTH_MAX"]),
    )
    # Assert
    assert actual == expected


def test_javascript_snippet_constants_match_the_rule_set():
    # Arrange
    source = snippets()["javascript"]
    names = ("LOWER", "UPPER", "DIGITS", "SYMBOLS_ALLOWED", "LOOK_ALIKE")
    expected = (
        CLASSES["lower"],
        CLASSES["upper"],
        CLASSES["digits"],
        RULES["symbols_allowed"],
        RULES["look_alike"]["characters"],
    )
    # Act
    actual = tuple(_js_constant(source, n) for n in names)
    # Assert
    assert actual == expected


def test_snippets_use_a_cryptographic_random_source():
    # Arrange
    sources = snippets()
    # Act
    flags = (
        "secrets.choice" in sources["python"],
        "crypto.getRandomValues" in sources["javascript"],
        "Math.random" in sources["javascript"],
        "random.choice" in sources["python"].replace("secrets.choice", ""),
    )
    # Assert
    assert flags == (True, True, False, False)
