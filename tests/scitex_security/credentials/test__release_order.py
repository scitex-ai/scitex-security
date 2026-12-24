"""A host only moves forward: a kept bundle never replaces a later manifest."""

from __future__ import annotations

import datetime as _dt
import json

import pytest
from _stub_hosts import NAME, OWNER, REF, day, sha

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


# --- a clock that was far ahead ------------------------------------------------

FAR = _dt.datetime(2036, 1, 1, tzinfo=_dt.timezone.utc)
CHANGES = {
    "add": lambda hosts: hosts.add("second.gpg", now=day(9)),
    "approve": lambda hosts: hosts.approve(now=day(9)),
    "put": lambda hosts: hosts.put(now=day(9)),
    "remove": lambda hosts: hosts.remove(NAME, now=day(9)),
}


@pytest.fixture
def signed_in_2036(hosts):
    hosts.add(now=FAR)
    return hosts


@pytest.mark.parametrize("change", CHANGES)
def test_every_change_works_after_a_clock_was_far_ahead(signed_in_2036, change):
    # Arrange
    hosts, before = signed_in_2036, signed_in_2036.pair("ctl")
    # Act
    rc = CHANGES[change](hosts)
    # Assert
    assert (rc, hosts.pair("ctl") == hosts.pair("worker") != before) == (0, True)


def test_approve_then_remove_after_an_approve_in_2036(signed_in_2036):
    # Arrange
    hosts = signed_in_2036
    hosts.approve(now=FAR)
    # Act
    rcs = [hosts.approve(now=day(9)), hosts.remove(NAME, now=day(10))]
    # Assert
    in_line = hosts.pair("ctl") == hosts.pair("worker")
    assert (rcs, NAME in hosts.names("ctl"), in_line) == ([0, 0], False, True)


def test_a_change_that_failed_does_not_replace_the_one_made_after_it(signed_in_2036):
    # Arrange -- both follow the manifest of 2036, so both have the same time
    hosts = signed_in_2036
    hosts.set("ctl", "refuse", REF)
    hosts.remove(NAME, now=day(9))
    hosts.clear("ctl", "refuse")
    hosts.approve(NAME, now=day(10))
    before = hosts.pairs()
    folder = next(p for p in hosts.bundles() if p.name.startswith("remove-"))
    doc = json.loads((folder / "bundle.json").read_text())
    doc["base_sha256"] = sha(hosts.pair("ctl")[0])
    (folder / "bundle.json").write_text(json.dumps(doc))
    # Act
    rc = hosts.finish(folder)
    # Assert
    assert (rc, hosts.pairs()) == (1, before)
