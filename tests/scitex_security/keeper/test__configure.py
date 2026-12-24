"""scitex_security.keeper._configure: show and tune the lending limits in the
keeper's config.yaml. Real files under tmp_path; no keeper, no root.
"""

from __future__ import annotations

import os

import pytest
import yaml

from scitex_security.keeper._configure import (
    current,
    edit_settings,
    parse_assignment,
    update_settings,
)
from scitex_security.secret._common import SecretError

PINNED = (
    "secret_grants:\n"
    "  allow: [github-*]\n"
    "  max_reads: 1\n"
    "  max_ttl: 1h\n"
    "  channel: mail\n"
)


def test_the_strict_old_values_are_replaced_and_other_keys_kept():
    # Arrange
    text = PINNED
    # Act
    new, changes = edit_settings(text, ["max_reads=0", "max_ttl=8h"])
    sec = yaml.safe_load(new)["secret_grants"]
    # Assert
    assert (sec, changes) == (
        {"allow": ["github-*"], "max_reads": 0, "max_ttl": "8h", "channel": "mail"},
        ["max_reads: 1 -> 0", "max_ttl: 1h -> 8h"],
    )


def test_setting_a_value_already_set_changes_nothing():
    # Arrange
    text = PINNED
    # Act
    got = edit_settings(text, ["max_reads=1"])
    # Assert
    assert got == (PINNED, [])


@pytest.mark.parametrize(
    "item",
    ["max_pending=5", "factors=code", "max_reads=-1", "max_ttl=25h", "max_reads"],
)
def test_safety_keys_bad_values_and_the_hard_ceiling_are_refused(item):
    # Arrange
    call = parse_assignment
    # Act
    try:
        call(item)
        code = None
    except SecretError as exc:
        code = exc.code
    # Assert
    assert code == 2


def test_show_lists_config_values_and_defaults():
    # Arrange
    text = PINNED
    # Act
    rows = {k: (v, pinned) for k, v, pinned in current(text)}
    # Assert
    assert (rows["max_reads"], rows["max_requests_per_hour"], rows["default_ttl"]) == (
        ("1", True),
        ("20", False),
        ("2h", False),
    )


def test_the_file_is_replaced_with_its_mode_and_a_backup_is_kept(tmp_path):
    # Arrange
    path = tmp_path / "config.yaml"
    path.write_text(PINNED)
    os.chmod(path, 0o640)
    # Act
    changes = update_settings(path, ["max_requests_per_hour=30"])
    # Assert
    assert (
        changes,
        oct(path.stat().st_mode & 0o777),
        (tmp_path / "config.yaml.prev").read_text(),
        yaml.safe_load(path.read_text())["secret_grants"]["max_requests_per_hour"],
    ) == (["max_requests_per_hour: 20 (default) -> 30"], "0o640", PINNED, 30)
