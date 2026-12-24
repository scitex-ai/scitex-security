"""Every host of a rollout is verified; one that does not verify goes back."""

from __future__ import annotations

import os
import subprocess

import pytest
from _helpers import raised
from _stub_hosts import NAME, OWNER, day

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


def test_a_host_with_the_bundle_that_does_not_verify_goes_back(hosts):
    # Arrange
    hosts.add()
    hosts.set("worker", "refuse", NAME)
    # Act
    rc = hosts.finish()
    # Assert
    assert (rc, hosts.pair("worker")) == (1, hosts.base)


def test_it_goes_back_to_the_newest_earlier_manifest(hosts):
    # Arrange
    hosts.approve(now=day(9))
    wanted = hosts.pair("worker")
    hosts.approve(now=day(10))
    hosts.set("worker", "refuse", OWNER)
    # Act
    rc = hosts.finish(hosts.bundles()[1])
    # Assert
    assert (rc, hosts.pair("worker") == wanted) == (1, True)


def test_it_does_not_go_back_to_a_pair_the_issuer_did_not_sign(hosts):
    # Arrange
    hosts.add()
    before = hosts.pair("worker")
    for sig in (hosts.root / "worker/trust/history").glob("*/manifest.json.sig"):
        sig.write_bytes(b"not a signature")
    hosts.set("worker", "refuse", NAME)
    # Act
    rc = hosts.finish()
    # Assert
    assert (rc, hosts.pair("worker")) == (1, before)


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


def test_a_host_that_went_back_twice_can_catch_up(hosts):
    # Arrange -- the worker refuses the second change, later also the first
    hosts.add(now=day(9))
    hosts.set("worker", "refuse", f"{NAME} second.gpg")
    hosts.add("second.gpg", now=day(10))
    hosts.finish(hosts.bundles()[0])
    went_back = hosts.pair("worker") == hosts.base
    hosts.clear("worker", "refuse")
    # Act
    rcs = [hosts.finish(folder) for folder in hosts.bundles()]
    # Assert
    in_line = hosts.pair("worker") == hosts.pair("ctl")
    assert (went_back, rcs, in_line) == (True, [0, 0], True)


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
