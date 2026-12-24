"""A host only moves forward: a kept bundle never replaces a later manifest."""

from __future__ import annotations

import pytest
from _helpers import raised
from _stub_hosts import NAME, OWNER, day, sha

from scitex_security._rotate._install import install_all


def _on_installed_base(hosts):
    """The first bundle, described as built on the controller's present manifest."""
    return hosts.edit_bundle(base_sha256=sha(hosts.pair("ctl")[0]))


def test_an_added_and_removed_entry_stays_removed(hosts):
    # Arrange
    hosts.add(now=day(9))
    hosts.remove(NAME, now=day(10))
    # Act
    hosts.finish(_on_installed_base(hosts))
    # Assert
    assert NAME not in hosts.names("ctl") | hosts.names("worker")


@pytest.fixture
def approved_twice(hosts):
    hosts.approve(now=day(9))
    hosts.approve(now=day(10))
    return hosts


def test_the_later_of_two_approvals_stays(approved_twice):
    # Arrange
    before = approved_twice.pairs()
    # Act
    approved_twice.finish(_on_installed_base(approved_twice))
    # Assert
    assert approved_twice.pairs() == before


def test_each_host_itself_keeps_the_later_approval(approved_twice):
    # Arrange
    hosts, before = approved_twice, approved_twice.pairs()
    work = hosts.bundles()[0]
    files = ["manifest.json", "manifest.json.sig", OWNER, "install_on_host.sh"]
    # Act
    results = install_all(hosts.cfg, work, work.name, files)
    # Assert
    assert (results["ctl"], hosts.pairs()) == ("FAIL", before)


def test_a_host_keeps_a_later_approval_than_one_it_never_had(hosts):
    # Arrange -- the first approval failed on the controller, the second did not
    hosts.set("ctl", "refuse", OWNER)
    hosts.approve(now=day(9))
    hosts.clear("ctl", "refuse")
    hosts.approve(now=day(10))
    before = hosts.pairs()
    # Act
    rc = hosts.finish(_on_installed_base(hosts))
    # Assert
    assert (rc, hosts.pairs()) == (1, before)


def test_nothing_is_signed_with_a_clock_behind_the_installed_manifest(hosts):
    # Arrange
    hosts.approve(now=day(10))
    # Act
    error = raised(hosts.approve, now=day(9))
    # Assert
    assert ("clock" in str(error), len(hosts.bundles())) == (True, 1)
