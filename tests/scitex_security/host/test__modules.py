"""scitex_security.host._modules: blocks that are written but not in force."""

from __future__ import annotations

import pytest

from scitex_security.host._modules import check_modules, forbidden_modules

from ._recorded_host import NEW, RecordedHost, levels

BLOCK = "/etc/modprobe.d/block.conf"


@pytest.mark.parametrize(
    "rule",
    [
        "install odd-proto /bin/false",
        "install odd_proto /usr/bin/true",
        "install odd_proto /bin/sh -c 'exit 1'",
        "blacklist odd-proto",
        "install odd_proto \\\n  /bin/false",
    ],
)
def test_forbidden_module_that_is_loaded_is_reported(tmp_path, rule):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write(BLOCK, rule + "\n")
    host.write("/proc/modules", "odd_proto 16384 0 - Live 0x0\n")
    # Act
    present, findings = check_modules(host.system(), NEW)
    # Assert
    assert (present, levels(findings, "modules")) == (("odd_proto",), ["todo"])


@pytest.mark.parametrize(
    "line",
    [
        "# install oddproto /bin/false",
        "options oddproto a=1",
        "install oddproto /sbin/modprobe --ignore-install oddproto",
    ],
)
def test_lines_that_forbid_nothing_are_not_rules(tmp_path, line):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write(BLOCK, line + "\n")
    # Act
    rules = forbidden_modules(host.system())
    # Assert
    assert rules == {}


def test_forbidden_module_that_is_not_loaded_is_good(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    # Act
    present, findings = check_modules(host.system(), NEW)
    # Assert
    assert (present, levels(findings, "modules")) == ((), ["ok"])


@pytest.mark.parametrize(
    ("rule", "found"),
    [("install oddproto /bin/false", ("oddproto",)), ("blacklist oddproto", ())],
)
def test_built_in_module_cannot_be_blocked(tmp_path, rule, found):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write(BLOCK, rule + "\n")
    host.write(f"/lib/modules/{NEW}/modules.builtin", "kernel/net/oddproto.ko\n")
    # Act
    present, _ = check_modules(host.system(), NEW)
    # Assert
    assert present == found


def test_missing_module_list_is_unknown(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    (host.root / "proc/modules").unlink()
    # Act
    present, findings = check_modules(host.system(), NEW)
    # Assert
    assert (present, levels(findings, "modules")) == (None, ["unknown"])
