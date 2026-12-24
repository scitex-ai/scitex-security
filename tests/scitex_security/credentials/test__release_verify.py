"""Every host of a rollout is verified; a pair that was there before stays."""

from __future__ import annotations

import os
import subprocess

import pytest
from _helpers import raised
from _stub_hosts import NAME, OWNER, REF, day

# --- a host that has the bundle already ----------------------------------------


def test_a_host_whose_connection_is_gone_still_verifies(hosts):
    # Arrange -- the worker missed the change; nobody reads its output now
    hosts.set("worker", "down", "")
    hosts.add()
    hosts.set("worker", "refuse", NAME)
    work = hosts.bundles()[0]
    reader, writer = os.pipe()
    os.close(reader)
    # Act
    subprocess.run(
        ["bash", str(work / "install_on_host.sh"), str(work)],
        stdout=writer,
        stderr=subprocess.DEVNULL,
        env=dict(os.environ, HOME=str(hosts.root / "worker")),
    )
    os.close(writer)
    # Assert
    assert hosts.pair("worker") == hosts.base


@pytest.mark.parametrize("host", ["ctl", "worker"])
@pytest.mark.parametrize("payload", [NAME, REF])
def test_a_host_with_the_bundle_that_does_not_verify_stays(hosts, host, payload):
    # Arrange
    hosts.add()
    before = hosts.pairs()
    hosts.set(host, "refuse", payload)
    # Act
    rc = hosts.finish()
    # Assert
    assert (rc, hosts.pairs()) == (1, before)


def test_the_line_of_that_host_says_that_nothing_changed(hosts, capfd):
    # Arrange
    hosts.add()
    hosts.set("worker", "refuse", NAME)
    capfd.readouterr()
    # Act
    hosts.finish()
    # Assert
    assert "does not verify here now; nothing changed" in capfd.readouterr().out


@pytest.fixture(params=["ctl", "worker"])
def removed_then_unreadable(hosts, request):
    """NAME was added and removed; the removal was sent again during a fault."""
    hosts.add(now=day(9))
    hosts.remove(NAME, now=day(10))
    hosts.set(request.param, "refuse", REF)
    hosts.rc = hosts.finish(hosts.bundles()[1])
    hosts.clear(request.param, "refuse")
    return hosts


def test_a_removed_entry_stays_removed_during_a_fault(removed_then_unreadable):
    # Arrange
    hosts = removed_then_unreadable
    # Act
    names = hosts.names("ctl") | hosts.names("worker")
    # Assert
    assert (hosts.rc, NAME in names) == (1, False)


def test_the_next_approve_does_not_bring_a_removed_entry_back(removed_then_unreadable):
    # Arrange
    hosts = removed_then_unreadable
    # Act
    rc = hosts.approve(now=day(11))
    # Assert
    in_line = hosts.pair("ctl") == hosts.pair("worker")
    assert (rc, NAME in hosts.names("ctl"), in_line) == (0, False, True)


@pytest.mark.parametrize("reference", ["absent.gpg", OWNER])
def test_a_bundle_with_another_reference_payload_is_refused(hosts, reference):
    # Arrange
    hosts.add()
    before = hosts.pairs()
    folder = hosts.edit_bundle(reference=reference)
    # Act
    error = raised(hosts.finish, folder)
    # Assert
    assert ("reference payload" in str(error), hosts.pairs()) == (True, before)


# --- the controller ------------------------------------------------------------


def test_a_skipped_controller_stops_the_rollout(hosts):
    # Arrange
    (hosts.root / "ctl/verifier.py").unlink()
    # Act
    rc = hosts.approve()
    # Assert
    assert (rc, hosts.pairs()) == (1, (hosts.base, hosts.base))


def test_a_skipped_worker_does_not_fail_the_command(hosts):
    # Arrange
    (hosts.root / "worker/verifier.py").unlink()
    # Act
    rc = hosts.approve()
    # Assert
    assert (rc, hosts.pair("worker")) == (0, hosts.base)


# --- a host stopped while it was going back ------------------------------------


@pytest.fixture
def stopped_going_back(hosts):
    """The worker has its previous manifest beside the signature of the new one."""
    hosts.set("worker", "refuse", NAME)
    hosts.set("worker", "kill-mv", "4")
    hosts.add()
    hosts.clear("worker", "refuse")
    return hosts


def test_a_previous_manifest_with_another_signature_is_named(stopped_going_back, capfd):
    # Arrange
    capfd.readouterr()
    # Act
    stopped_going_back.finish(dry_run=True)
    # Assert
    assert "worker: the previous manifest with another" in capfd.readouterr().out


def test_the_bundle_completes_a_host_stopped_going_back(stopped_going_back):
    # Arrange
    hosts = stopped_going_back
    # Act
    rc = hosts.finish()
    # Assert
    assert (rc, hosts.pair("worker") == hosts.pair("ctl")) == (0, True)


# --- a removal after a failed add ----------------------------------------------


def test_a_removal_reaches_a_host_that_never_had_the_entry(hosts):
    # Arrange -- the worker refused the new entry and went back
    hosts.set("worker", "refuse", NAME)
    hosts.add(now=day(9))
    # Act
    rc = hosts.remove(NAME, now=day(10))
    # Assert
    assert (rc, hosts.pair("worker") == hosts.pair("ctl")) == (0, True)
