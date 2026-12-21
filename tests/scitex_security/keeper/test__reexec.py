"""scitex_security.keeper._reexec: re-running a command as the keeper
account through sudo (fixture text, injected runners)."""

from __future__ import annotations

from ._keeper_fixtures import OLD_UNIT_CAT, Runner, pw_lookup

from scitex_security.keeper._discover import discover
from scitex_security.keeper._reexec import as_keeper, keeper_args, sudo_argv

OLD_HOME = {"scitex-grants": "/var/lib/scitex-grants"}


def _dep():
    return discover(
        Runner(units={"scitex-security-grants.service": OLD_UNIT_CAT}),
        pw_lookup(OLD_HOME),
        lambda p: True,
    )


def test_keeper_args_are_the_words_after_keeper():
    # Arrange
    argv = ["/usr/bin/scitex-security", "--json", "keeper", "add", "cf", "--replace"]
    # Act
    args = keeper_args(argv)
    # Assert
    assert args == ["add", "cf", "--replace"]


def test_sudo_argv_is_a_list_with_the_keeper_venv():
    # Arrange
    dep = _dep()
    # Act
    argv = sudo_argv(dep, ["list", "--json"])
    # Assert
    assert argv == [
        "sudo",
        "-u",
        "scitex-grants",
        "-H",
        "/opt/scitex-grants/venv/bin/scitex-security",
        "keeper",
        "list",
        "--json",
    ]


def test_as_keeper_reexecs_root_and_acts_as_the_keeper():
    # Arrange
    seen = []
    argv = ["scitex-security", "keeper", "add", "x y; rm -rf /"]
    # Act
    as_root = as_keeper(
        _dep(), user="root", argv=argv, execvp=lambda f, a: seen.append((f, a))
    )
    as_self = as_keeper(_dep(), user="scitex-grants", argv=argv, execvp=None)
    root_ok = as_keeper(_dep(), user="root", allow_root=True, argv=argv, execvp=None)
    # Assert
    assert (as_root, as_self, root_ok, seen) == (
        False,
        True,
        True,
        [
            (
                "sudo",
                [
                    "sudo",
                    "-u",
                    "scitex-grants",
                    "-H",
                    "/opt/scitex-grants/venv/bin/scitex-security",
                    "keeper",
                    "add",
                    "x y; rm -rf /",
                ],
            )
        ],
    )


# EOF
