"""scitex_security.keeper._discover and ._reexec: finding the keeper and
re-running a command as its account (fixture text, injected runners)."""

from __future__ import annotations

import pytest
from _keeper_fixtures import NEW_UNIT_CAT, OLD_UNIT_CAT, Runner, pw_lookup

from scitex_security.keeper._discover import discover, env_for, parse_unit
from scitex_security.keeper._reexec import as_keeper, keeper_args, sudo_argv
from scitex_security.secret._common import SecretError

OLD_HOME = {"scitex-grants": "/var/lib/scitex-grants"}


def _dep():
    return discover(
        Runner(units={"scitex-security-grants.service": OLD_UNIT_CAT}),
        pw_lookup(OLD_HOME),
        lambda p: True,
    )


def test_parse_unit_reads_user_exec_socket_env_and_files():
    # Arrange
    name = "scitex-security-grants.service"
    # Act
    info = parse_unit(OLD_UNIT_CAT, name)
    # Assert
    assert (
        info.user,
        info.group,
        str(info.exec_path),
        str(info.socket),
        info.runtime_dir,
        info.env,
        [p for p, _ in info.files],
    ) == (
        "scitex-grants",
        "scitex-grants",
        "/opt/scitex-grants/venv/bin/scitex-security",
        "/run/scitex-grants/keeper.sock",
        "scitex-grants",
        {"PW_GPG": "/usr/bin/gpg"},
        [
            "/etc/systemd/system/scitex-security-grants.service",
            "/etc/systemd/system/scitex-security-grants.service.d/override.conf",
        ],
    )


def test_parse_unit_comment_naming_a_path_is_not_a_file_header():
    # Arrange
    text = OLD_UNIT_CAT
    # Act
    info = parse_unit(text, "x.service")
    # Assert
    assert "# /run/scitex-grants, 0750" in info.files[0][1]


def test_parse_unit_socket_equals_form_and_exec_prefix():
    # Arrange
    text = (
        "[Service]\n"
        "ExecStart=-/v/bin/scitex-security secret serve-grants --socket=/run/k.sock\n"
    )
    # Act
    info = parse_unit(text, "x.service")
    # Assert
    assert (str(info.exec_path), str(info.socket)) == (
        "/v/bin/scitex-security",
        "/run/k.sock",
    )


def test_discover_old_names_from_the_unit():
    # Arrange
    runner = Runner(units={"scitex-security-grants.service": OLD_UNIT_CAT})
    # Act
    dep = discover(runner, pw_lookup(OLD_HOME), exists=lambda p: True)
    # Assert
    assert (
        dep.unit,
        dep.user,
        str(dep.home),
        str(dep.venv),
        str(dep.socket),
        str(dep.config),
    ) == (
        "scitex-security-grants.service",
        "scitex-grants",
        "/var/lib/scitex-grants",
        "/opt/scitex-grants/venv",
        "/run/scitex-grants/keeper.sock",
        "/var/lib/scitex-grants/.scitex/security/config.yaml",
    )


def test_discover_prefers_the_new_unit_when_both_exist():
    # Arrange
    runner = Runner(
        units={
            "scitex-security-grants.service": OLD_UNIT_CAT,
            "scitex-security-keeper.service": NEW_UNIT_CAT,
        }
    )
    homes = pw_lookup({"scitex-security": "/var/lib/scitex-security"})
    # Act
    dep = discover(runner, homes, lambda p: True)
    # Assert
    assert (dep.unit, dep.user, str(dep.socket), dep.group) == (
        "scitex-security-keeper.service",
        "scitex-security",
        "/run/scitex-security/keeper.sock",
        "scitex-grants",
    )


def test_discover_falls_back_to_the_account_without_a_unit():
    # Arrange
    exists = lambda p: p.startswith("/var/lib/")  # noqa: E731
    # Act
    dep = discover(Runner(), pw_lookup(OLD_HOME), exists=exists)
    # Assert
    assert (dep.unit_found, dep.unit, str(dep.exe), str(dep.socket)) == (
        False,
        "scitex-security-grants.service",
        "/var/lib/scitex-grants/venv/bin/scitex-security",
        "/run/scitex-grants/keeper.sock",
    )


def test_discover_refuses_a_host_without_keeper():
    # Arrange
    runner = Runner()
    # Act
    # Assert
    with pytest.raises(SecretError, match="no secret keeper"):
        discover(runner, pw_lookup({}), lambda p: False)


def test_settings_follow_the_keeper_home(tmp_path):
    # Arrange
    home = tmp_path / "home"
    cfg = home / ".scitex" / "security" / "config.yaml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("secret_grants:\n  allow: [cf-*]\n  deny: [cf-root]\n")
    dep = discover(
        Runner(units={"scitex-security-grants.service": OLD_UNIT_CAT}),
        pw_lookup({"scitex-grants": str(home)}),
        lambda p: True,
    )
    # Act
    s = dep.settings()
    # Assert
    assert (
        s.store,
        s.allow,
        s.requestable("cf-dns.gpg"),
        s.requestable("cf-root.gpg"),
        env_for(dep, {})["SCITEX_SECURITY_CONFIG"],
    ) == (
        home / ".scitex" / "security" / "restricted" / "store",
        ("cf-*",),
        True,
        False,
        str(cfg),
    )


# ------------------------------------------------------------------ re-exec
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
