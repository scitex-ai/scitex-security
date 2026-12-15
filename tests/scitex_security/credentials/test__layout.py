"""credentials layout: one user-side root, and a plan-only migration."""

from __future__ import annotations

import subprocess
from pathlib import Path

from scitex_security._rotate._install import render_installer
from scitex_security.credentials import (
    migration_plan,
    security_home,
    store_dir,
    trust_link_state,
)


def test_trust_link_state_ok_for_the_right_target(tmp_path):
    # Arrange
    env = {"SCITEX_SECURITY_HOME": str(tmp_path / "sec")}
    (tmp_path / "sec").mkdir()
    (tmp_path / "sec" / "trust").symlink_to(tmp_path / "etc")
    # Act
    state = trust_link_state(str(tmp_path / "etc"), env)
    # Assert
    assert state == "ok"


def test_trust_link_state_flags_a_wrong_target(tmp_path):
    # Arrange
    env = {"SCITEX_SECURITY_HOME": str(tmp_path / "sec")}
    (tmp_path / "sec").mkdir()
    (tmp_path / "sec" / "trust").symlink_to(tmp_path / "elsewhere")
    # Act
    state = trust_link_state(str(tmp_path / "etc"), env)
    # Assert
    assert state == "WRONG-TARGET"


def test_migration_plan_ends_with_the_trust_link(tmp_path):
    # Arrange
    env = {"SCITEX_SECURITY_HOME": str(tmp_path / "sec")}
    # Act
    last = migration_plan(home=tmp_path, environ=env, trust_dir="/etc/scitex-secrets")[
        -1
    ]
    # Assert
    assert (last.action, last.target) == ("link", str(tmp_path / "sec" / "trust"))


def test_rendered_installer_is_valid_bash_in_replace_mode(fleet, tmp_path):
    # Arrange
    script = tmp_path / "install.sh"
    script.write_text(
        render_installer(
            fleet["cfg"],
            "o@example.org.gpg",
            "o@example.org.gpg",
            "1" * 64,
            "2" * 64,
            mode="replace",
            reference="ref@example.org.gpg",
        )
    )
    # Act
    result = subprocess.run(["bash", "-n", str(script)], capture_output=True)
    # Assert
    assert result.returncode == 0


def test_security_home_prefers_its_own_variable(tmp_path):
    # Arrange
    env = {
        "SCITEX_SECURITY_HOME": str(tmp_path / "sec"),
        "SCITEX_DIR": str(tmp_path / "x"),
    }
    # Act
    root = security_home(env)
    # Assert
    assert root == tmp_path / "sec"


def test_security_home_follows_scitex_dir(tmp_path):
    # Arrange
    env = {"SCITEX_DIR": str(tmp_path / "scitex")}
    # Act
    root = security_home(env)
    # Assert
    assert root == tmp_path / "scitex" / "security"


def test_store_is_under_the_root(tmp_path):
    # Arrange
    env = {"SCITEX_SECURITY_HOME": str(tmp_path)}
    # Act
    store = store_dir(env)
    # Assert
    assert store == tmp_path / "store"


def test_migration_plan_maps_pw_into_the_store(tmp_path):
    # Arrange
    (tmp_path / ".pw").mkdir()
    (tmp_path / ".pw" / "a@example.org.gpg").write_bytes(b"x")
    env = {"SCITEX_SECURITY_HOME": str(tmp_path / "sec")}
    # Act
    steps = migration_plan(home=tmp_path, environ=env)
    # Assert
    first = steps[0]
    assert (first.action, first.files, Path(first.target)) == (
        "move",
        1,
        tmp_path / "sec" / "store",
    )


def test_migration_plan_moves_nothing(tmp_path):
    # Arrange
    (tmp_path / ".pw").mkdir()
    (tmp_path / ".pw" / "a@example.org.gpg").write_bytes(b"x")
    env = {"SCITEX_SECURITY_HOME": str(tmp_path / "sec")}
    # Act
    migration_plan(home=tmp_path, environ=env)
    # Assert
    assert (tmp_path / ".pw" / "a@example.org.gpg").exists() and not (
        tmp_path / "sec"
    ).exists()


def test_migration_plan_marks_absent_sources(tmp_path):
    # Arrange
    env = {"SCITEX_SECURITY_HOME": str(tmp_path / "sec")}
    # Act
    steps = migration_plan(home=tmp_path, environ=env)
    # Assert
    assert {s.action for s in steps[:3]} == {"absent"}
