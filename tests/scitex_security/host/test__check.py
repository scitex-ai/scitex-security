"""scitex_security.host.check_host: the whole report on recorded machines."""

from __future__ import annotations

import json
import os

import pytest

from scitex_security.host import check_host

from ._recorded_host import DEBIAN, NEW, OLD, RecordedHost


def test_all_good_is_exit_zero(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    # Act
    report = host.check()
    # Assert
    assert (report.exit_code, report.summary) == (
        0,
        "Good: the newest installed kernel runs, no security update waits, "
        "no restart needed.",
    )


def test_repaired_kernel_installed_but_old_one_running_is_exit_one(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    # Act
    report = host.check()
    # Assert
    assert (
        report.exit_code,
        f"runs {OLD}, not the installed {NEW}" in report.summary,
    ) == (1, True)


def test_old_lists_are_exit_one_and_say_what_is_not_known(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.lists_refreshed(days_ago=12)
    # Act
    report = host.check()
    # Assert
    assert (report.exit_code, report.summary) == (
        1,
        "Something to do: the package lists are 12 days old. "
        "Not determined: newer security updates are unknown.",
    )


def test_no_apt_is_exit_two(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    for name in ("apt", "apt-config"):
        (host.bin / name).unlink()
    # Act
    report = host.check()
    # Assert
    assert (report.status, report.exit_code) == ("unknown", 2)


def test_forbidden_module_that_is_loaded_is_exit_one(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write("/proc/modules", "oddproto 16384 0 - Live 0x0\n")
    # Act
    report = host.check()
    # Assert
    assert (report.exit_code, report.forbidden_modules_present) == (1, ("oddproto",))


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_block_file_that_cannot_be_read_is_exit_two(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write("/etc/modprobe.d/closed.conf").chmod(0)
    # Act
    report = host.check()
    # Assert
    assert (report.exit_code, report.summary) == (
        2,
        "Not determined: modules could not be checked.",
    )


def test_wsl_summary_does_not_call_the_kernel_good(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs("6.6.99.1-microsoft-standard-WSL2")
    # Act
    report = host.check()
    # Assert
    assert report.summary == (
        "Good: no security update waits, no restart needed. "
        "Note: the kernel is Windows' matter (WSL)."
    )


def test_debian_is_supported(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write("/etc/os-release", DEBIAN)
    # Act
    report = host.check()
    # Assert
    assert (report.status, report.system) == ("good", "Debian 12")


@pytest.mark.parametrize("text", ['ID="rocky"\nPRETTY_NAME="Rocky Linux 9"\n', ""])
def test_another_system_is_not_supported(tmp_path, text):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write("/etc/os-release", text)
    # Act
    report = host.check()
    # Assert
    assert (report.exit_code, report.summary.startswith("Not supported here")) == (
        2,
        True,
    )


def test_empty_tree_is_never_good(tmp_path):
    # Arrange
    folder = tmp_path / "etc"
    folder.mkdir()
    (folder / "os-release").write_text("ID=ubuntu\n")
    # Act
    report = check_host(tmp_path)
    # Assert
    assert report.exit_code != 0


def test_report_is_plain_data_for_json(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    # Act
    data = json.loads(json.dumps(host.check().to_dict()))
    # Assert
    assert (data["exit_code"], data["kernel"]["running"]) == (1, OLD)


def test_text_begins_with_the_summary(tmp_path):
    # Arrange
    report = RecordedHost(tmp_path).check()
    # Act
    first = report.to_text().splitlines()[0]
    # Assert
    assert first == report.summary
