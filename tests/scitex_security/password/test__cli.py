"""``scitex-security password`` through the real click entry point."""

from __future__ import annotations

import json

from click.testing import CliRunner

from scitex_security.cli import main
from scitex_security.password import rules


def _run(*args):
    return CliRunner().invoke(main, ["password", *args])


def test_generate_prints_one_line_per_password():
    # Arrange
    args = ("generate", "--length", "20", "--count", "4")
    # Act
    result = _run(*args)
    # Assert
    assert len(result.stdout.splitlines()) == 4


def test_generate_lines_have_the_asked_length():
    # Arrange
    args = ("generate", "--length", "20", "--count", "4")
    # Act
    lines = _run(*args).stdout.splitlines()
    # Assert
    assert {len(x) for x in lines} == {20}


def test_generate_exits_zero():
    # Arrange
    args = ("generate",)
    # Act
    result = _run(*args)
    # Assert
    assert result.exit_code == 0


def test_generate_json_has_the_response_keys():
    # Arrange
    args = ("generate", "--json")
    # Act
    result = _run(*args)
    # Assert
    assert sorted(json.loads(result.stdout)) == [
        "classes",
        "count",
        "entropy_bits",
        "length",
        "passwords",
    ]


def test_generate_respects_classes():
    # Arrange
    args = ("generate", "--classes", "digits", "--length", "30")
    # Act
    result = _run(*args)
    # Assert
    assert result.stdout.strip().isdigit()


def test_generate_out_of_range_exits_two():
    # Arrange
    args = ("generate", "--length", "3")
    # Act
    result = _run(*args)
    # Assert
    assert result.exit_code == 2


def test_generate_unknown_class_exits_two():
    # Arrange
    args = ("generate", "--classes", "emoji")
    # Act
    result = _run(*args)
    # Assert
    assert result.exit_code == 2


def test_rules_json_is_the_rule_set():
    # Arrange
    args = ("rules", "--json")
    # Act
    result = _run(*args)
    # Assert
    assert json.loads(result.stdout) == rules()


def test_rules_text_names_the_limits():
    # Arrange
    args = ("rules",)
    # Act
    result = _run(*args)
    # Assert
    assert "length: 8 to 128" in result.stdout
