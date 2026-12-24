"""Signing, per-host installation and finishing a kept bundle, with real processes.

The rendered installer runs in temporary host directories (`_stub_hosts`):
real bash, gpg and gpgv with throwaway keys; short programs stand in for
sudo, ssh and the verifier.
"""

from __future__ import annotations

import datetime as _dt
import json

import pytest
from _helpers import raised
from _stub_hosts import NAME, OWNER, REF, StubFleet, environ, sha

from scitex_security._rotate._bundle import write_bundle
from scitex_security._rotate._common import Abort
from scitex_security._rotate._install import install_all
from scitex_security._rotate._logic import manifest_plus_one
from scitex_security.credentials import install_bundle, remove_payloads


@pytest.fixture
def hosts(tmp_path, keys):
    fleet = StubFleet(tmp_path, keys)
    with environ(**fleet.env):
        yield fleet


def _finish(hosts, bundle=None, **kw):
    kw.setdefault("confirm", lambda prompt: "install")
    return install_bundle(
        hosts.cfg, bundle or hosts.bundles()[0], signer_available=lambda c: True, **kw
    )


def _day(hour):
    return _dt.datetime(2026, 12, 25, hour, tzinfo=_dt.timezone.utc)


# --- the installer, run for real ---------------------------------------------


def test_add_installs_the_same_pair_on_every_host(hosts):
    # Arrange
    before = hosts.base
    # Act
    rc = hosts.add()
    # Assert
    assert (rc, hosts.pair("ctl") == hosts.pair("worker") != before) == (0, True)


FAILURES = {
    "new payload refused": ("refuse", NAME),
    "reference payload refused": ("refuse", REF),
    "first rename fails": ("fail-mv", "1"),
    "second rename fails": ("fail-mv", "2"),
}


@pytest.mark.parametrize("failure", FAILURES, ids=str)
def test_a_failed_host_returns_to_its_previous_pair(hosts, failure):
    # Arrange
    hosts.set("worker", *FAILURES[failure])
    # Act
    rc = hosts.add()
    # Assert
    assert (rc, hosts.pair("worker") == hosts.base) == (1, True)


def test_approve_also_returns_to_the_previous_pair(hosts):
    # Arrange
    hosts.set("ctl", "refuse", "owner@example.org.gpg")
    # Act
    rc = hosts.approve()
    # Assert
    assert (rc, hosts.pair("ctl") == hosts.base) == (1, True)


def _rotate_install(hosts):
    """The last steps of rotate-credential: one more entry, same generation."""
    from conftest import dummy_sign, encrypt

    cipher = encrypt(hosts.keys, "host", b"export A=1\n")
    manifest = manifest_plus_one(json.loads(hosts.base[0]), OWNER, NAME, sha(cipher))
    work = hosts.root / "ctl/runtime/rotate-1"
    work.mkdir(parents=True)
    (work / NAME).write_bytes(cipher)
    bundle = write_bundle(
        hosts.cfg,
        work,
        mode="add",
        name=NAME,
        old_name=OWNER,
        reference=OWNER,
        base=hosts.base[0],
        manifest=manifest,
        sig=dummy_sign(hosts.keys)(hosts.cfg, work, manifest),
    )
    return install_all(hosts.cfg, work, work.name, bundle.files)


def test_a_rotated_payload_installs_on_every_host(hosts):
    # Arrange
    wanted = {"ctl": "PASS", "worker": "PASS"}
    # Act
    results = _rotate_install(hosts)
    # Assert
    assert (results, hosts.pair("ctl") == hosts.pair("worker")) == (wanted, True)


def test_a_missed_rotated_payload_can_be_sent_again(hosts):
    # Arrange
    hosts.set("worker", "refuse", NAME)
    _rotate_install(hosts)
    hosts.clear("worker", "refuse")
    # Act
    rc = _finish(hosts)
    # Assert
    assert (rc, hosts.pair("ctl") == hosts.pair("worker")) == (0, True)


def test_a_failed_host_leaves_no_staged_files(hosts):
    # Arrange
    hosts.set("ctl", "fail-mv", "2")
    # Act
    hosts.add()
    # Assert
    assert list((hosts.root / "ctl/trust").glob("*.new")) == []


def test_an_interrupted_host_has_an_incomplete_pair(hosts):
    # Arrange -- the state the next tests start from
    hosts.set("worker", "kill-mv", "2")
    # Act
    hosts.add()
    # Assert
    assert hosts.pair("worker") == (hosts.pair("ctl")[0], hosts.base[1])


def test_running_again_completes_an_interrupted_host(hosts):
    # Arrange
    hosts.set("worker", "kill-mv", "2")
    hosts.add()
    # Act
    rc = _finish(hosts)
    # Assert
    assert (rc, hosts.pair("worker") == hosts.pair("ctl")) == (0, True)


def test_an_interrupted_host_can_still_return_to_its_previous_pair(hosts):
    # Arrange
    hosts.set("worker", "kill-mv", "2")
    hosts.add()
    hosts.set("worker", "refuse", NAME)
    # Act
    rc = _finish(hosts)
    # Assert
    assert (rc, hosts.pair("worker") == hosts.base) == (1, True)


def test_an_interrupted_controller_refuses_a_new_change(hosts):
    # Arrange
    hosts.set("ctl", "kill-mv", "2")
    hosts.add()
    # Act
    error = raised(hosts.add, "other.gpg")
    # Assert
    assert "install-bundle" in str(error)


def test_running_again_completes_an_interrupted_controller(hosts):
    # Arrange
    hosts.set("ctl", "kill-mv", "2")
    hosts.add()
    # Act
    rc = _finish(hosts)
    # Assert
    assert (rc, NAME in hosts.names("ctl") & hosts.names("worker")) == (0, True)


@pytest.mark.parametrize("folder", ["store", "overrides"])
def test_a_host_holding_another_file_of_that_name_refuses(hosts, folder):
    # Arrange
    (hosts.root / "ctl" / folder).mkdir(exist_ok=True)
    (hosts.root / "ctl" / folder / NAME).write_bytes(b"another ciphertext")
    # Act
    rc = hosts.add()
    # Assert
    assert (rc, hosts.pair("ctl") == hosts.base) == (1, True)


def test_a_name_that_looks_like_a_placeholder_installs(hosts):
    # Arrange
    name = "x__TRUST__.gpg"
    # Act
    rc = hosts.add(name)
    # Assert
    assert (rc, name in hosts.names("worker")) == (0, True)


# --- one failed host -----------------------------------------------------------


def test_no_other_host_is_changed_after_the_controller_failed(hosts):
    # Arrange
    hosts.set("ctl", "refuse", NAME)
    # Act
    hosts.add()
    # Assert
    results = hosts.decisions()[-1]["results"]
    assert (results["worker"][:9], hosts.pair("worker") == hosts.base) == (
        "NOT-TRIED",
        True,
    )


@pytest.fixture
def worker_missed_it(hosts):
    """The worker was down during the add and is back now."""
    hosts.set("worker", "down", "")
    hosts.add(now=_day(9))
    hosts.clear("worker", "down")
    return hosts


def test_the_report_names_each_hosts_manifest_and_the_command(hosts, capfd):
    # Arrange
    hosts.set("worker", "refuse", NAME)
    # Act
    hosts.add()
    # Assert
    out = capfd.readouterr().out
    wanted = [
        "ctl: the new manifest",
        "worker: the previous manifest",
        f"scitex-security credentials install-bundle {hosts.bundles()[0]}",
    ]
    assert [w for w in wanted if w not in out] == []


def test_the_kept_bundle_reaches_the_host_that_missed_it(worker_missed_it):
    # Arrange
    hosts = worker_missed_it
    # Act
    rc = _finish(hosts)
    # Assert
    assert (rc, hosts.pair("worker") == hosts.pair("ctl")) == (0, True)


def test_sending_the_bundle_again_changes_nothing(worker_missed_it):
    # Arrange
    hosts = worker_missed_it
    _finish(hosts)
    before = hosts.pair("worker")
    # Act
    rc = _finish(hosts, confirm=lambda prompt: "must not be asked")
    # Assert
    assert (rc, hosts.pair("worker") == before) == (0, True)


def test_a_dry_run_sends_nothing(worker_missed_it):
    # Arrange
    hosts = worker_missed_it
    # Act
    _finish(hosts, dry_run=True)
    # Assert
    assert hosts.pair("worker") == hosts.base


def test_a_host_that_is_still_down_is_reported_as_unfinished(hosts):
    # Arrange
    hosts.set("worker", "down", "")
    hosts.add()
    # Act
    rc = _finish(hosts)
    # Assert
    assert rc == 1


def test_two_missed_bundles_are_sent_one_after_the_other(hosts):
    # Arrange
    hosts.set("worker", "down", "")
    hosts.add(now=_day(9))
    hosts.add("second.gpg", now=_day(10))
    hosts.clear("worker", "down")
    # Act
    rcs = [_finish(hosts, b) for b in hosts.bundles()]
    # Assert
    assert (rcs, hosts.pair("worker") == hosts.pair("ctl")) == ([0, 0], True)


def test_a_bundle_is_not_sent_to_a_host_with_an_unrelated_manifest(hosts):
    # Arrange -- the worker missed the first bundle; only the second is sent
    hosts.set("worker", "down", "")
    hosts.add(now=_day(9))
    hosts.add("second.gpg", now=_day(10))
    hosts.clear("worker", "down")
    # Act
    rc = _finish(hosts, hosts.bundles()[1])
    # Assert
    assert (rc, hosts.pair("worker") == hosts.base) == (1, True)


def test_a_bundle_the_controller_never_had_is_refused(hosts):
    # Arrange -- the first add failed on the controller, a later one succeeded
    hosts.set("ctl", "refuse", NAME)
    hosts.add(now=_day(9))
    hosts.add("second.gpg", now=_day(10))
    # Act
    error = raised(_finish, hosts, hosts.bundles()[0])
    # Assert
    assert "does not fit" in str(error)


def test_a_changed_bundle_is_refused(worker_missed_it):
    # Arrange
    hosts = worker_missed_it
    path = hosts.bundles()[0] / "bundle.json"
    doc = json.loads(path.read_text())
    manifest = hosts.base[0]
    (path.parent / "manifest.json").write_bytes(manifest)
    path.write_text(json.dumps(dict(doc, manifest_sha256=doc["base_sha256"])))
    # Act
    error = raised(_finish, hosts)
    # Assert
    assert "not signed" in str(error)


def test_a_new_entry_is_not_sent_without_the_typed_word(worker_missed_it):
    # Arrange
    hosts = worker_missed_it
    # Act
    error = raised(_finish, hosts, yes=True)
    # Assert
    assert isinstance(error, Abort)


def test_a_failed_signature_is_logged(hosts):
    # Arrange
    def sign(cfg, work, manifest):
        raise Abort("sign failed (rc=2)")

    # Act
    raised(hosts.add, sign=sign)
    # Assert
    assert [d["decision"] for d in hosts.decisions()] == [
        "install",
        "failed-before-install",
    ]


# --- add, then change and remove, with the default settings ----------------------


def test_two_adds_on_one_day_then_remove(hosts):
    # Arrange
    names = ["backup.nas.gpg", "backup.s3.gpg"]
    # Act
    rcs = [hosts.add(n, now=_day(h)) for n, h in zip(names, (9, 10))]
    rcs.append(
        remove_payloads(
            hosts.cfg,
            names[:1],
            yes=True,
            sign=_signer(hosts),
            now=_day(11),
        )
    )
    # Assert
    assert (rcs, hosts.names("worker") & set(names)) == ([0, 0, 0], {names[1]})


def test_an_added_entry_can_be_approved_again(hosts):
    # Arrange
    hosts.add()
    # Act
    rc = hosts.approve(NAME)
    # Assert
    assert (rc, hosts.pair("worker") == hosts.pair("ctl")) == (0, True)


def _signer(hosts):
    from conftest import dummy_sign

    return dummy_sign(hosts.keys)


# --- the base must be signed --------------------------------------------------------


@pytest.mark.parametrize("change", ["add", "approve", "remove"])
def test_a_base_with_an_extra_entry_is_refused(hosts, change):
    # Arrange
    doc = json.loads(hosts.base[0])
    doc["payloads"]["extra.gpg"] = {"ciphertext_sha256": "e" * 64, "kind": "x"}
    hosts.set("ctl", "trust/manifest.json", json.dumps(doc))
    call = {
        "add": hosts.add,
        "approve": hosts.approve,
        "remove": lambda: remove_payloads(
            hosts.cfg, ["owner@example.org.gpg"], yes=True, sign=_signer(hosts)
        ),
    }[change]
    # Act
    error = raised(call)
    # Assert
    assert "not signed by the pinned issuer" in str(error)
