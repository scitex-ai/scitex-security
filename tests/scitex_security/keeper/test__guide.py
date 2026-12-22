"""scitex_security.keeper._guide: the login guide and its profile script."""

from __future__ import annotations

import stat
import subprocess

from scitex_security.keeper._guide import GUIDE_LINES, guide_text, install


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
        ["scitex-security", "keeper", "list-grants"],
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


# EOF
