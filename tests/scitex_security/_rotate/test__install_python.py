"""The installer names a missing system Python instead of blaming the signature."""

import subprocess

from scitex_security._rotate._install import INSTALLER


def test_a_host_without_the_system_python_says_so(tmp_path):
    # Arrange
    script = tmp_path / "install.sh"
    script.write_text(INSTALLER.replace("/usr/bin/python3", "/nonexistent/python3"))
    # Act
    result = subprocess.run(
        ["bash", str(script), str(tmp_path)], capture_output=True, text=True, timeout=30
    )
    # Assert
    assert (result.returncode, "FAIL no /nonexistent/python3" in result.stdout) == (1, True)
