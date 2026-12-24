"""Launcher <-> isolated ``python -I`` worker tests (aborts before any value or key use)."""

import os
import sys

import pytest
from _helpers import raised, working_dir
from click.testing import CliRunner

from scitex_security._redact._core import SECRET_NAME_RE
from scitex_security._rotate._launch import (
    ENTRY_SCRIPT,
    RotationConfigError,
    load_rotate_settings,
    rotate_credential,
)
from scitex_security._rotate._settings import settings_from_mapping
from scitex_security.cli import main

SYSTEM_PYTHON = "/usr/bin/python3"
needs_system_python = pytest.mark.skipif(
    not os.access(SYSTEM_PYTHON, os.X_OK),
    reason="no /usr/bin/python3 for the -I worker",
)


def _cfg(python=SYSTEM_PYTHON):
    return settings_from_mapping(
        {
            "controller": "ctl",
            "hosts": ["ctl"],
            "issuer_fingerprint": "0123456789ABCDEF0123456789ABCDEF01234567",
            "github": {"dotfiles_repo": "owner/.dotfiles"},
            "python": python,
        }
    )


def _never_confirm(prompt):
    raise AssertionError("confirmation must not be requested before signing")


def test_entry_script_ships_inside_the_package():
    # Arrange
    path = ENTRY_SCRIPT
    # Act
    exists = path.is_file()
    # Assert
    assert exists is True


@needs_system_python
def test_isolated_worker_aborts_on_invalid_payload_name():
    # Arrange
    cfg = _cfg()
    # Act
    status = rotate_credential(
        "not-a-payload.gpg",
        "GH_TOKEN",
        dry_run=True,
        settings=cfg,
        confirm=_never_confirm,
    )
    # Assert
    assert status == 2


def test_isolated_worker_runs_with_current_interpreter_under_dash_i():
    # Arrange
    cfg = _cfg(python=sys.executable)
    # Act
    status = rotate_credential(
        "bash-config-x.gpg", "lower", dry_run=True, settings=cfg, confirm=_never_confirm
    )
    # Assert
    assert status == 2


def test_missing_rotate_config_is_a_config_error(tmp_path):
    # Arrange
    config = tmp_path / "config.yaml"
    config.write_text("redact: {}\n")
    # Act
    error = raised(load_rotate_settings, config)
    # Assert
    assert isinstance(error, RotationConfigError)


TRUST_CONFIG = """rotate_credential:
  controller: ctl
  hosts: [ctl]
  issuer_fingerprint: 0123456789ABCDEF0123456789ABCDEF01234567
  trust_dir: /somewhere/else
  github: {dotfiles_repo: owner/dotfiles}
"""


@pytest.fixture
def checkout(tmp_path):
    """A repository with its own config; the user scope is an empty directory."""
    config = tmp_path / "repo" / ".scitex" / "security" / "config.yaml"
    config.parent.mkdir(parents=True)
    (tmp_path / "repo" / ".git").mkdir()
    config.write_text(TRUST_CONFIG)
    before = {
        k: os.environ.pop(k, None)
        for k in ("SCITEX_DIR", "SCITEX_SECURITY_HOME", "SCITEX_SECURITY_CONFIG")
    }
    os.environ["SCITEX_DIR"] = str(tmp_path / "user")
    try:
        with working_dir(tmp_path / "repo"):
            yield config
    finally:
        del os.environ["SCITEX_DIR"]
        os.environ.update({k: v for k, v in before.items() if v is not None})


def test_project_config_may_not_set_trust_for_a_signing_command(checkout):
    # Arrange
    wanted = "may not set trust_dir, issuer_fingerprint"
    # Act
    error = raised(load_rotate_settings, signing=True)
    # Assert
    assert wanted in str(error)


def test_project_config_still_serves_a_reading_command(checkout):
    # Arrange
    expected = "/somewhere/else"
    # Act
    cfg = load_rotate_settings()
    # Assert
    assert cfg.trust_dir == expected


def test_the_same_file_named_explicitly_serves_a_signing_command(checkout):
    # Arrange
    expected = "/somewhere/else"
    # Act
    cfg = load_rotate_settings(checkout, signing=True)
    # Assert
    assert cfg.trust_dir == expected


def test_the_users_own_config_in_a_repository_serves_a_signing_command(checkout):
    # Arrange -- a home directory that is itself a git checkout
    os.environ["SCITEX_DIR"] = str(checkout.parent.parent)
    # Act
    cfg = load_rotate_settings(signing=True)
    # Assert
    assert cfg.trust_dir == "/somewhere/else"


@pytest.mark.parametrize(
    "args",
    [
        ["credentials", "add", "x.gpg", "--ciphertext", __file__, "--sha256", "0" * 64],
        ["credentials", "approve", "x", "--ciphertext", __file__, "--sha256", "0" * 64],
        ["credentials", "put", "x.gpg", "--value-stdin"],
        ["credentials", "remove", "x.gpg"],
        ["credentials", "install-bundle", os.path.dirname(__file__)],
        ["credentials", "tidy-history"],
    ],
    ids=lambda a: a[1],
)
def test_every_signing_command_refuses_the_project_config(checkout, args):
    # Arrange
    runner = CliRunner(env=cli_env())
    # Act
    result = runner.invoke(main, args)
    # Assert
    assert "is the project configuration" in result.output


def test_rotation_refuses_the_project_config(checkout):
    # Arrange
    name = "bash-config-" + "0" * 24 + ".gpg"
    # Act
    error = raised(rotate_credential, name, "GH_TOKEN", confirm=_never_confirm)
    # Assert
    assert "is the project configuration" in str(error)


def cli_env(**extra):
    env = {k: None for k in os.environ if SECRET_NAME_RE.search(k)}
    env.update(extra)
    return env


def test_rotate_credential_without_config_reports_missing_hosts(tmp_path):
    # Arrange
    runner = CliRunner(
        env=cli_env(SCITEX_DIR=str(tmp_path), SCITEX_SECURITY_CONFIG=None)
    )
    # Act
    result = runner.invoke(
        main,
        [
            "rotate-credential",
            "bash-config-0123456789abcdef01234567.gpg",
            "GH_TOKEN",
            "--dry-run",
        ],
        catch_exceptions=False,
    )
    # Assert
    assert result.exit_code == 2


def test_rotate_credential_help_states_hidden_prompt_only():
    # Arrange
    runner = CliRunner()
    # Act
    result = runner.invoke(main, ["rotate-credential", "--help"])
    # Assert
    assert "hidden prompt" in result.output
