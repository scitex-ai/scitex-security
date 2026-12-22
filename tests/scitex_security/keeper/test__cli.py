"""scitex_security.keeper._cli: what the commands accept and refuse
before they touch a keeper (no keeper is needed on the test host)."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from scitex_security.cli import main
from scitex_security.keeper._guide import guide_text


def _run(*args):
    return CliRunner().invoke(main, ["keeper", *args])


def test_cli_login_guide_print_shows_the_guide():
    # Arrange
    args = ("login-guide", "--print")
    # Act
    result = _run(*args)
    # Assert
    assert (result.exit_code, result.output) == (0, guide_text())


def test_cli_grants_is_list_grants():
    # Arrange
    names = ("list-grants", "grants")
    # Act
    codes = [_run(name, "--help").exit_code for name in names]
    # Assert
    assert codes == [0, 2]


def test_cli_add_offers_dry_run_and_yes():
    # Arrange
    args = ("add", "--help")
    # Act
    result = _run(*args)
    # Assert
    assert [flag in result.output for flag in ("--dry-run", "--yes", "-y")] == [
        True,
        True,
        True,
    ]


@pytest.mark.parametrize("extra", [(), ("--dry-run",), ("--replace", "--yes")])
def test_cli_add_refuses_a_bad_name_before_anything_else(extra):
    # Arrange
    name = "../etc/passwd"
    # Act
    result = _run("add", name, *extra)
    # Assert
    assert (result.exit_code != 0, "bad name" in result.output) == (True, True)


# EOF
