"""credentials put for several payloads: hidden input, one test per value, one ``install``."""

from __future__ import annotations

import json
import os
import signal

import pytest
from _stub_hosts import OWNER, REF, day, sha
from click.testing import CliRunner
from conftest import dummy_sign, encrypt

from scitex_security._rotate._common import Abort
from scitex_security._rotate._install import install_all
from scitex_security.cli import main
from scitex_security.credentials import (
    AUTH_FAIL,
    OK,
    CheckResult,
    ask_values,
    hosts_behind,
    put_values,
)

SECOND = "zweite@example.org.gpg"


def typed(*lines):
    """A terminal on which these lines are typed, one per question."""
    left = list(lines)
    return lambda prompt: left.pop(0)


def server(results):
    """A mail server that answers by value and records what it was asked."""
    asked = []

    def check(name, value):
        asked.append((name, value))
        return [CheckResult("imap", "mail.example.org", name, results.get(value, OK))]

    check.asked = asked
    return check


def put(hosts, names, ask, *, check=None, confirm=None, **kw):
    kw.setdefault("now", day(9))
    return put_values(
        hosts.cfg,
        names,
        check=check,
        ask=ask,
        confirm=confirm or (lambda prompt: "install"),
        encrypt=lambda cfg, plain, reference: encrypt(hosts.keys, "host", plain),
        gnupghome=str(hosts.keys["base"] / "host"),
        sign=dummy_sign(hosts.keys),
        **kw,
    )


@pytest.fixture
def two(hosts):
    """The stub fleet with a second mailbox entry on every host."""
    hosts.add(SECOND, kind="email_value", now=day(1))
    return hosts


def hash_of(hosts, host, name):
    return json.loads(hosts.pair(host)[0])["payloads"][name]["ciphertext_sha256"]


def test_both_entries_change_on_every_host(two):
    # Arrange
    before = [hash_of(two, h, n) for h in ("ctl", "worker") for n in (OWNER, SECOND)]
    # Act
    put(two, [OWNER, SECOND], typed("a1", "a1", "b2", "b2"))
    # Assert
    after = [hash_of(two, h, n) for h in ("ctl", "worker") for n in (OWNER, SECOND)]
    assert [x == y for x, y in zip(before, after)] == [False] * 4


def test_the_word_is_asked_once_for_the_list(two):
    # Arrange
    prompts = []

    def confirm(prompt):
        prompts.append(prompt)
        return "install"

    # Act
    put(two, [OWNER, SECOND], typed("a1", "a1", "b2", "b2"), confirm=confirm)
    # Assert
    assert len(prompts) == 1


def test_success_is_status_zero(two):
    # Arrange
    ask = typed("a1", "a1", "b2", "b2")
    # Act
    status = put(two, [OWNER, SECOND], ask)
    # Assert
    assert status == 0


def test_another_word_changes_nothing(two):
    # Arrange
    before = two.pairs()
    # Act
    with pytest.raises(Abort, match="not confirmed"):
        put(two, [OWNER], typed("a1", "a1"), confirm=lambda prompt: "yes")
    # Assert
    assert two.pairs() == before


def test_a_dry_run_changes_nothing(two):
    # Arrange
    before = two.pairs()
    # Act
    put(two, [OWNER, SECOND], typed("a1", "a1", "b2", "b2"), dry_run=True)
    # Assert
    assert two.pairs() == before


def test_an_entry_without_an_accepted_value_stays_unchanged(two):
    # Arrange
    before = hash_of(two, "ctl", SECOND)
    check = server({"wrong": AUTH_FAIL})
    # Act
    put(two, [OWNER, SECOND], typed("a1", "a1", *["wrong"] * 4), check=check)
    # Assert
    assert hash_of(two, "ctl", SECOND) == before


def test_refusals_do_not_lose_the_accepted_entry(two):
    # Arrange
    before = hash_of(two, "worker", OWNER)
    check = server({"wrong": AUTH_FAIL})
    # Act
    put(two, [OWNER, SECOND], typed("a1", "a1", *["wrong"] * 4), check=check)
    # Assert
    assert hash_of(two, "worker", OWNER) != before


def test_an_entry_left_out_does_not_count_as_success(two):
    # Arrange
    check = server({"wrong": AUTH_FAIL})
    # Act
    status = put(two, [OWNER, SECOND], typed("a1", "a1", *["wrong"] * 4), check=check)
    # Assert
    assert status == 1


def test_a_refused_value_is_asked_for_again():
    # Arrange
    check = server({"wrong": AUTH_FAIL})
    # Act
    values = ask_values(["a"], check, typed("wrong", "wrong", "a1", "a1"))
    # Assert
    assert values == {"a": "a1"}


def test_two_refusals_stop_before_a_third_login():
    # Arrange
    check = server({"wrong": AUTH_FAIL})
    # Act
    ask_values(["a", "b", "c"], check, typed(*["wrong"] * 6))
    # Assert
    assert len(check.asked) == 2


def test_refusals_of_different_entries_count_together():
    # Arrange
    check = server({"wrong": AUTH_FAIL})
    lines = ["wrong", "wrong", "a1", "a1", "wrong", "wrong", "b1", "b1"]
    # Act
    values = ask_values(["a", "b"], check, typed(*lines))
    # Assert
    assert values == {"a": "a1"}


def test_a_server_without_an_answer_is_asked_once():
    # Arrange
    check = server({"a1": "ERROR (TimeoutError)"})
    # Act
    ask_values(["a", "b"], check, typed("a1", "a1", "b2", "b2"))
    # Assert
    assert len(check.asked) == 1


def test_no_accepted_value_signs_nothing(two):
    # Arrange
    before = two.pairs()
    check = server({"wrong": AUTH_FAIL})
    # Act
    with pytest.raises(Abort, match="nothing signed"):
        put(two, [OWNER], typed(*["wrong"] * 4), check=check)
    # Assert
    assert two.pairs() == before


def test_two_different_values_are_asked_again():
    # Arrange
    ask = typed("a1", "a2", "a3", "a3")
    # Act
    values = ask_values(["a"], None, ask)
    # Assert
    assert values == {"a": "a3"}


def test_a_mistyped_value_never_reaches_the_server():
    # Arrange
    check = server({})
    # Act
    ask_values(["a"], check, typed("a1", "a2", "a3", "a3"))
    # Assert
    assert check.asked == [("a", "a3")]


def test_nothing_is_asked_while_a_host_is_down(two):
    # Arrange
    two.set("worker", "down", "")
    # Act
    call = lambda: put(two, [OWNER], typed())  # noqa: E731
    # Assert
    with pytest.raises(Abort, match="nothing asked .*worker"):
        call()


def test_a_host_that_is_down_can_be_left_out(two):
    # Arrange
    before = hash_of(two, "ctl", OWNER)
    two.set("worker", "down", "")
    # Act
    put(two, [OWNER], typed("a1", "a1"), without=["worker"])
    # Assert
    assert hash_of(two, "ctl", OWNER) != before


def test_a_host_left_out_catches_up_with_the_kept_bundles(two):
    # Arrange
    known = set(two.bundles())
    put(two, [OWNER, SECOND], typed("a1", "a1", "b2", "b2"), without=["worker"])
    new = sorted(set(two.bundles()) - known, key=lambda p: p.stat().st_mtime_ns)
    # Act
    for bundle in new:
        two.finish(bundle, now=day(10))
    # Assert
    assert two.pair("worker") == two.pair("ctl")


def test_the_controller_cannot_be_left_out(two):
    # Arrange
    call = lambda: put(two, [OWNER], typed(), without=["ctl"])  # noqa: E731
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected, match="not a host that can be left out"):
        call()


def test_one_directory_holds_the_new_files(two):
    # Arrange
    names = [OWNER, SECOND]
    # Act
    put(two, names, typed("a1", "a1", "b2", "b2"))
    # Assert
    folder = next((two.root / "ctl/runtime").glob("put-several-*"))
    held = {p.name: sha(p.read_bytes()) for p in folder.iterdir()}
    assert held == {n: hash_of(two, "worker", n) for n in names}


def test_a_closed_window_does_not_stop_the_installation(two):
    # Arrange
    before = hash_of(two, "worker", OWNER)

    def confirm(prompt):
        return "install"

    def install(cfg, work, bundle_name, files):
        os.kill(os.getpid(), signal.SIGHUP)
        return install_all(cfg, work, bundle_name, files)

    # Act
    put(two, [OWNER], typed("a1", "a1"), confirm=confirm, install=install)
    # Assert
    assert hash_of(two, "worker", OWNER) != before


def test_a_host_with_another_manifest_is_behind(worker_missed_it):
    # Arrange
    cfg = worker_missed_it.cfg
    # Act
    behind = hosts_behind(cfg)
    # Assert
    assert list(behind) == ["worker"]


def test_a_failing_host_stops_before_the_next_entry(two):
    # Arrange
    before = hash_of(two, "ctl", SECOND)
    two.set("worker", "down", "")
    # Act
    put(
        two,
        [OWNER, SECOND],
        typed("a1", "a1", "b2", "b2"),
        behind=lambda cfg: {},  # it went down after the look
    )
    # Assert
    assert hash_of(two, "ctl", SECOND) == before


def test_the_reference_entry_is_refused_without_another_reference(two):
    # Arrange
    call = lambda: put(two, [REF], typed("a1", "a1"))  # noqa: E731
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected, match="--reference"):
        call()


def test_the_reference_entry_changes_with_another_reference(two):
    # Arrange
    before = hash_of(two, "worker", REF)
    # Act
    put(two, [REF], typed("a1", "a1"), reference=OWNER)
    # Assert
    assert hash_of(two, "worker", REF) != before


def test_no_file_holds_a_typed_value(two):
    # Arrange
    secret = "typed-value-7731"
    # Act
    put(two, [OWNER], typed(secret, secret))
    # Assert
    files = [p for p in two.root.rglob("*") if p.is_file()]
    assert [p for p in files if secret.encode() in p.read_bytes()] == []


def test_the_log_says_that_the_word_was_typed(two):
    # Arrange
    ask = typed("a1", "a1")
    # Act
    put(two, [OWNER], ask)
    # Assert
    assert two.decisions()[-1]["decision"] == "installed"


@pytest.mark.parametrize(
    "args",
    [
        ["a.gpg", "b.gpg", "--value-stdin"],
        ["a.gpg", "--yes"],
        ["a.gpg", "--value-stdin", "--no-check"],
        ["a.gpg", "--value-stdin", "--without", "worker"],
    ],
    ids=[
        "two-from-stdin",
        "yes-without-stdin",
        "no-check-with-stdin",
        "without-with-stdin",
    ],
)
def test_the_command_refuses_options_that_do_not_fit(args):
    # Arrange
    runner = CliRunner()
    # Act
    result = runner.invoke(main, ["credentials", "put", *args])
    # Assert
    assert result.exit_code == 2


# EOF
