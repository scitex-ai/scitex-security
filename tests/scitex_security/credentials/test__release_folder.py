"""The folder given to ``install-bundle`` is only read; hosts get a private copy."""

from __future__ import annotations

import os

import pytest
from _helpers import raised
from _stub_hosts import NAME

from scitex_security._rotate._install import install_all


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777], ids=oct)
def test_a_folder_others_can_write_to_is_refused(worker_missed_it, mode):
    # Arrange
    hosts = worker_missed_it
    hosts.bundles()[0].chmod(mode)
    # Act
    error = raised(hosts.finish)
    # Assert
    assert ("writable" in str(error), hosts.pair("worker")) == (True, hosts.base)


@pytest.mark.parametrize("member", ["bundle.json", "manifest.json", NAME])
@pytest.mark.parametrize("kind", ["link", "fifo"])
def test_a_member_that_is_no_regular_file_is_refused(worker_missed_it, member, kind):
    # Arrange
    hosts = worker_missed_it
    folder = hosts.bundles()[0]
    path = folder / member
    path.rename(hosts.root / "moved")
    path.symlink_to(hosts.root / "moved") if kind == "link" else os.mkfifo(path)
    # Act
    error = raised(hosts.finish, folder)
    # Assert
    assert ("regular file" in str(error), hosts.pair("worker")) == (True, hosts.base)


def test_the_folder_itself_is_never_written_to(worker_missed_it):
    # Arrange
    hosts = worker_missed_it
    other = hosts.root / "other-file"
    other.write_text("unchanged")
    script = hosts.bundles()[0] / "install_on_host.sh"
    script.unlink()
    script.symlink_to(other)
    # Act
    rc = hosts.finish()
    # Assert
    assert (rc, other.read_text()) == (0, "unchanged")


def test_hosts_are_installed_from_a_private_copy(worker_missed_it):
    # Arrange
    hosts, seen = worker_missed_it, []
    kept = hosts.bundles()[0]

    def install(cfg, work, name, files):
        seen.append((work == kept, oct(work.stat().st_mode & 0o777)))
        return install_all(cfg, work, name, files)

    # Act
    rc = hosts.finish(install=install)
    # Assert
    assert (rc, seen) == (0, [(False, "0o700")])


def test_the_private_copy_is_removed_afterwards(worker_missed_it):
    # Arrange
    runtime = worker_missed_it.root / "ctl/runtime"
    before = sorted(p.name for p in runtime.iterdir())
    # Act
    worker_missed_it.finish()
    # Assert
    assert sorted(p.name for p in runtime.iterdir()) == before


def test_the_report_after_a_second_failure_names_the_kept_folder(hosts, capfd):
    # Arrange
    hosts.set("worker", "refuse", NAME)
    hosts.add()
    capfd.readouterr()
    # Act
    hosts.finish()
    # Assert
    assert f"install-bundle {hosts.bundles()[0]}" in capfd.readouterr().out
