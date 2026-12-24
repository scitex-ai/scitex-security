"""scitex_security.host._updates: what waits by the local package lists."""

from __future__ import annotations

import pytest

from scitex_security.host._updates import Update, check_updates

from ._recorded_host import RecordedHost, levels

LIBX = "libx1/noble-security 1.0-3 amd64 [upgradable from: 1.0-1]\n"
LIBX_ORDINARY = "libx1/noble-updates 1.0-4 amd64 [upgradable from: 1.0-1]\n"
KERNEL = (
    "linux-image-generic/noble-updates 6.8.0-909.909 amd64 "
    "[upgradable from: 6.8.0-905.905]\n"
)


def test_security_update_behind_a_newer_ordinary_one_is_found(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.pending(security=LIBX, everything=LIBX_ORDINARY)
    # Act
    state, _ = check_updates(host.system())
    # Assert
    assert (state.security_updates, state.other_updates) == (
        (Update("libx1", "1.0-1", "1.0-3"),),
        (),
    )


def test_suite_list_with_security_in_it_counts_as_security(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.pending("y/noble-updates,noble-security 2 all [upgradable from: 1]\n")
    # Act
    state, _ = check_updates(host.system())
    # Assert
    assert [u.package for u in state.security_updates] == ["y"]


def test_ordinary_updates_are_a_note(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.pending(LIBX_ORDINARY)
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert levels(findings, "updates") == ["ok", "note"]


def test_newer_ordinary_kernel_is_named(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.pending(everything=KERNEL)
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert any("a newer kernel is offered" in f.text for f in findings)


def test_old_lists_make_no_waiting_update_an_unknown(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.lists_refreshed(days_ago=12)
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert (levels(findings, "lists"), levels(findings, "updates")) == (
        ["todo"],
        ["unknown"],
    )


def test_security_index_that_stopped_loading_is_seen_behind_fresh_lists(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.lists_refreshed(days_ago=0.1, index_days_ago=60)
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert (levels(findings, "lists"), levels(findings, "updates")) == (
        ["todo"],
        ["unknown"],
    )


def test_without_a_stamp_the_date_in_the_index_tells_the_age(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.lists_refreshed(days_ago=2)
    (host.root / "var/lib/apt/periodic/update-success-stamp").unlink()
    # Act
    state, _ = check_updates(host.system())
    # Assert
    assert state.lists_age_days == 2.0


def test_lists_without_a_security_source_are_something_to_do(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    for index in (host.root / "var/lib/apt/lists").iterdir():
        index.unlink()
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert (levels(findings, "lists"), levels(findings, "updates")) == (
        ["todo"],
        ["unknown"],
    )


def _apt_missing(host):
    (host.bin / "apt").unlink()


def _apt_failing(host):
    host.program("apt", "#!/bin/sh\nexit 100\n")


@pytest.mark.parametrize("change", [_apt_missing, _apt_failing])
def test_apt_without_an_answer_leaves_the_updates_unknown(tmp_path, change):
    # Arrange
    host = RecordedHost(tmp_path)
    change(host)
    # Act
    state, findings = check_updates(host.system())
    # Assert
    assert (state.security_updates, levels(findings, "updates")) == (None, ["unknown"])


def test_automatic_updates_that_are_off_are_a_note(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.automatic_updates("0", ran_days_ago=0)
    # Act
    state, findings = check_updates(host.system())
    # Assert
    assert (state.unattended_upgrades, levels(findings, "automatic")) == (
        False,
        ["note"],
    )


def _ran_long_ago(host):
    host.automatic_updates("1", ran_days_ago=10)


def _program_missing(host):
    (host.root / "usr/bin/unattended-upgrade").unlink()


def _timer_not_enabled(host):
    folder = host.root / "etc/systemd/system/timers.target.wants"
    (folder / "apt-daily-upgrade.timer").unlink()


def _timer_masked(host):
    folder = host.root / "etc/systemd/system"
    (folder / "apt-daily-upgrade.timer").symlink_to("/dev/null")


@pytest.mark.parametrize(
    "change", [_ran_long_ago, _program_missing, _timer_not_enabled, _timer_masked]
)
def test_automatic_updates_that_are_on_but_do_not_run_are_seen(tmp_path, change):
    # Arrange
    host = RecordedHost(tmp_path)
    change(host)
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert levels(findings, "automatic") == ["todo"]


def test_automatic_updates_without_a_recorded_run_are_unknown(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    (host.root / "var/lib/apt/periodic/unattended-upgrades-stamp").unlink()
    # Act
    _, findings = check_updates(host.system())
    # Assert
    assert levels(findings, "automatic") == ["unknown"]
