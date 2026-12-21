"""scitex_security.keeper: allow editing, the secrets table, the login guide."""

from __future__ import annotations

import os
import stat
import subprocess

import pytest
import yaml

from scitex_security.keeper._allow import edit_allow, patterns, update_config
from scitex_security.keeper._guide import GUIDE_LINES, guide_text, install
from scitex_security.keeper._listing import format_table, stored_secrets
from scitex_security.secret._common import SecretError
from scitex_security.secret._grant_model import GrantSettings

CONFIG = """\
secret_grants:
  channel: mail
  allow: [cf-dns]
  factors: [code, totp]
  max_ttl: 1h
  max_pending: 1
redact:
  gitleaks_config: /x
"""


def _settings(text):
    return GrantSettings.load(config=yaml.safe_load(text), environ={"HOME": "/h"})


# --------------------------------------------------------------------- allow
def test_edit_allow_adds_and_keeps_every_other_key():
    # Arrange
    before = yaml.safe_load(CONFIG)
    # Act
    text, changed = edit_allow(CONFIG, "github-*")
    # Assert
    before["secret_grants"]["allow"] = ["cf-dns", "github-*"]
    assert (changed, yaml.safe_load(text)) == (True, before)


def test_edit_allow_keeps_key_order():
    # Arrange
    text, _ = edit_allow(CONFIG, "github-*")
    # Act
    keys = list(yaml.safe_load(text)["secret_grants"])
    # Assert
    assert keys == ["channel", "allow", "factors", "max_ttl", "max_pending"]


def test_edit_allow_remove_and_noop():
    # Arrange
    removed, _ = edit_allow(CONFIG, "cf-dns", remove=True)
    # Act
    results = (
        patterns(removed),
        edit_allow(CONFIG, "cf-dns")[1],
        edit_allow(CONFIG, "nope", remove=True)[1],
    )
    # Assert
    assert results == (([], []), False, False)


def test_edit_allow_creates_the_section():
    # Arrange
    text = "redact: {}\n"
    # Act
    new, _ = edit_allow(text, "cf-dns.gpg")
    # Assert
    assert yaml.safe_load(new) == {"redact": {}, "secret_grants": {"allow": ["cf-dns"]}}


def test_edit_allow_refuses_a_bad_pattern():
    # Arrange
    pattern = "a b\nc"
    # Act
    # Assert
    with pytest.raises(SecretError):
        edit_allow(CONFIG, pattern)


def test_update_config_keeps_mode_and_previous_text(tmp_path):
    # Arrange
    path = tmp_path / "config.yaml"
    path.write_text(CONFIG)
    os.chmod(path, 0o640)
    # Act
    changed = update_config(path, "github-*")
    # Assert
    assert (
        changed,
        stat.S_IMODE(path.stat().st_mode),
        (tmp_path / "config.yaml.prev").read_text(),
        patterns(path.read_text())[0],
        sorted(p.name for p in tmp_path.iterdir()),
    ) == (
        True,
        0o640,
        CONFIG,
        ["cf-dns", "github-*"],
        ["config.yaml", "config.yaml.prev"],
    )


# ---------------------------------------------------------------------- list
def test_stored_secrets_sorted_with_lendable_marks(tmp_path):
    # Arrange
    for name, size in (("zz.gpg", 3), ("cf-dns.gpg", 10), ("cf-dns.policy.json", 1)):
        (tmp_path / name).write_bytes(b"x" * size)
    (tmp_path / ".retired").mkdir()
    (tmp_path / ".retired" / "old.gpg").write_bytes(b"x")
    settings = _settings(CONFIG)
    # Act
    entries = stored_secrets(tmp_path, settings.requestable)
    # Assert
    assert [(e.name, e.size, e.lendable) for e in entries] == [
        ("cf-dns", 10, True),
        ("zz", 3, False),
    ]


def test_format_table_marks_lendable_in_both_languages(tmp_path):
    # Arrange
    (tmp_path / "cf-dns.gpg").write_bytes(b"x")
    (tmp_path / "zz.gpg").write_bytes(b"x")
    entries = stored_secrets(tmp_path, _settings(CONFIG).requestable)
    # Act
    lines = format_table(entries)
    # Assert
    assert (
        lines[0].split(),
        lines[1].endswith("貸出可 (lendable)"),
        lines[2].endswith("不可 (not lendable)"),
    ) == (["NAME", "DATE", "SIZE", "LEND"], True, True)


def test_format_table_empty_store_says_how_to_add():
    # Arrange
    entries = []
    # Act
    lines = format_table(entries)
    # Assert
    assert "scitex-security keeper add NAME" in lines[0]


# --------------------------------------------------------------------- guide
def test_guide_lists_only_the_five_keeper_commands():
    # Arrange
    text = guide_text()
    # Act
    commands = [line.split("#")[0].split() for line in text.splitlines()]
    # Assert
    assert commands == [
        ["scitex-security", "keeper", "status"],
        ["scitex-security", "keeper", "list"],
        ["scitex-security", "keeper", "add", "NAME"],
        ["scitex-security", "keeper", "grants"],
        ["scitex-security", "keeper", "allow", "PATTERN"],
    ]


def test_installed_guide_prints_in_interactive_sh_only(tmp_path):
    # Arrange
    path = install(tmp_path / "scitex-security-keeper.sh")
    # Act
    interactive = subprocess.run(
        ["sh", "-i", "-c", f". {path}"], capture_output=True, text=True, timeout=10
    ).stdout
    batch = subprocess.run(
        ["sh", "-c", f". {path}"], capture_output=True, text=True, timeout=10
    ).stdout
    # Assert
    assert (
        interactive.splitlines(),
        batch,
        stat.S_IMODE(path.stat().st_mode),
    ) == (list(GUIDE_LINES), "", 0o644)


def test_cli_login_guide_print_shows_the_guide():
    # Arrange
    from click.testing import CliRunner

    from scitex_security.cli import main

    # Act
    result = CliRunner().invoke(main, ["keeper", "login-guide", "--print"])
    # Assert
    assert (result.exit_code, result.output) == (0, guide_text())


# EOF
