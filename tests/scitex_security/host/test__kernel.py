"""scitex_security.host._kernel: which kernel runs, which is installed."""

from __future__ import annotations

import pytest

from scitex_security.host._kernel import check_kernel

from ._recorded_host import NEW, OLD, RecordedHost, levels


def _text(findings, area):
    return next(f.text for f in findings if f.area == area)


def test_old_kernel_running_is_reported_with_both_names(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert (state.running, state.newest_installed, state.is_newest_running) == (
        OLD,
        NEW,
        False,
    )


def test_old_kernel_running_needs_a_restart_without_a_marker(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    # Act
    state, findings = check_kernel(host.system())
    # Assert
    assert (state.restart_needed, levels(findings, "restart")) == (True, ["todo"])


def test_restart_since_is_the_earlier_of_marker_and_kernel_package(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    host.installed((OLD, "6.8.0-901.901"), (NEW, "6.8.0-905.905"), days_ago=9)
    host.restart_marker(1)
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert round(host.system().age_days(state.restart_since)) == 9


def test_marker_alone_asks_for_a_restart_and_names_each_package_once(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.restart_marker(1, "libc6", "dbus", "libc6")
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert (state.is_newest_running, state.restart_needed, state.restart_packages) == (
        True,
        True,
        ("libc6", "dbus"),
    )


def test_restart_that_took_the_old_kernel_again_points_to_the_start_menu(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    host.up_for(days=1)  # the packages are two days old
    # Act
    _, findings = check_kernel(host.system())
    # Assert
    assert "GRUB" in _text(findings, "kernel")


def test_kernel_waiting_since_before_a_long_uptime_has_no_menu_hint(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    host.up_for(days=40)
    # Act
    _, findings = check_kernel(host.system())
    # Assert
    assert "GRUB" not in _text(findings, "kernel")


def test_same_name_but_older_build_is_not_the_installed_kernel(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(NEW, signature="6.8.0-905.904")
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert (state.is_newest_running, state.restart_needed) == (False, True)


def test_debian_build_is_read_from_proc_version(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs("6.1.0-90-amd64")
    (host.root / "proc/version_signature").unlink()
    host.write("/proc/version", "Linux version 6.1.0-90-amd64 #1 Debian 6.1.90-1 (x)\n")
    host.installed(("6.1.0-90-amd64", "6.1.91-1"))
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert state.is_newest_running is False


@pytest.mark.parametrize(
    ("running", "newer"),
    [
        ("6.8.0-99-generic", "6.8.0-101-generic"),
        ("6.8.0-1021-aws", "6.8.0-1030-aws"),
        ("6.1.0-18-cloud-amd64", "6.1.0-21-cloud-amd64"),
        ("6.12.43+deb13-amd64", "6.12.48+deb13-amd64"),
        ("5.15.0-130-generic", "6.8.0-50-generic"),
    ],
)
def test_releases_are_compared_by_number(tmp_path, running, newer):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(running)
    host.installed((running, "1"), (newer, "2"))
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert state.newest_installed == newer


def test_newer_kernel_of_another_flavour_does_not_count(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.installed((NEW, "6.8.0-905.905"), ("6.8.0-999-lowlatency", "6.8.0-999.999"))
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert (state.newest_installed, state.is_newest_running) == (NEW, True)


def test_removed_kernel_package_does_not_count_as_installed(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    removed = "rc |linux-image-6.8.0-999-generic|6.8.0-999.999\n"
    host.installed((NEW, "6.8.0-905.905"), extra=removed)
    # Act
    state, _ = check_kernel(host.system())
    # Assert
    assert state.newest_installed == NEW


def _without_dpkg(host):
    (host.bin / "dpkg-query").unlink()


def _own_build(host):
    host.runs("6.9.1-mybuild")


def _package_removed(host):
    host.runs("6.8.0-999-generic")


def _no_package_that_brings_newer_ones(host):
    row = f"ii |linux-image-{NEW}|6.8.0-905.905\n"
    (host.bin / "dpkg-query.txt").write_text(row)


@pytest.mark.parametrize(
    "change",
    [_without_dpkg, _own_build, _package_removed, _no_package_that_brings_newer_ones],
)
def test_kernel_that_cannot_be_judged_is_unknown(tmp_path, change):
    # Arrange
    host = RecordedHost(tmp_path)
    change(host)
    # Act
    state, findings = check_kernel(host.system())
    # Assert
    assert (
        state.is_newest_running,
        state.restart_needed,
        levels(findings, "kernel"),
    ) == (None, None, ["unknown"])


def test_wsl_kernel_is_left_to_windows(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs("6.6.99.1-microsoft-standard-WSL2")
    # Act
    _, findings = check_kernel(host.system())
    # Assert
    assert "Windows" in _text(findings, "kernel")
