"""scitex_security.keeper._allow: editing secret_grants.allow in place."""

from __future__ import annotations

import os
import stat

import pytest
import yaml
from ._keeper_fixtures import CONFIG

from scitex_security.keeper._allow import edit_allow, patterns, update_config
from scitex_security.secret._common import SecretError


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


# EOF
