"""scitex_security.secret._grant_wait: ``grant-wait`` and ``request --wait``.

The real CLI in a subprocess, real gpg, and the command channel's helper
program as the operator's mail (see _grant_fixtures.py); the wait loop
itself also against a keeper function with an injected clock. No mocks;
dummy secrets only. A test that checks several facts of ONE outcome
compares them as one tuple.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time

import pytest
from _grant_fixtures import SECRET, ge, stored  # noqa: F401

from scitex_security.secret._common import SecretError
from scitex_security.secret._grant_wait import (
    ERROR_PATIENCE_S,
    wait_for_grant,
)

REASON = "rotate the dummy record"


def _start(env, *args) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "scitex_security", "secret", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env.env(env.keeper_home),
        cwd=str(env.root),
    )


def _asked(env, timeout_s: float = 60.0):
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        notices = env.asked()
        if notices:
            return notices[0]
        time.sleep(0.2)
    raise AssertionError("the operator was never asked")


# ----------------------------------------------------------------- real CLI
def test_request_wait_returns_0_as_soon_as_the_operator_approves(stored):
    # Arrange
    proc = _start(stored, "request", "tmp-token", "--reason", REASON, "--wait")
    notice = _asked(stored)
    # Act
    stored.answer(notice, f"OK {stored.code_in(notice)}")
    out, err = proc.communicate(timeout=90)
    read = stored.cli("read-granted", "tmp-token")
    # Assert
    assert (
        proc.returncode,
        out.decode().strip().startswith("g-"),
        out.count(b"\n"),
        "is approved" in err.decode(),
        (read.returncode, read.stdout),
    ) == (0, True, 1, True, (0, SECRET))


def test_grant_wait_exits_3_when_the_operator_denies(stored):
    # Arrange
    grant_id = stored.cli("request", "tmp-token", "--reason", REASON).stdout
    proc = _start(stored, "grant-wait", grant_id.decode().strip(), "--interval", "2")
    # Act
    stored.answer(stored.asked()[0], "NO")
    out, err = proc.communicate(timeout=90)
    # Assert
    assert (
        proc.returncode,
        out.decode().strip(),
        "denied: denied by the operator" in err.decode(),
    ) == (3, "denied", True)


def test_grant_wait_by_name_with_json_shows_the_approved_grant(stored):
    # Arrange
    stored.cli("request", "tmp-token", "--reason", REASON)
    notice = stored.asked()[0]
    stored.answer(notice, f"OK {stored.code_in(notice)}")
    # Act
    r = stored.cli("grant-wait", "tmp-token", "--json")
    grant = json.loads(r.stdout)
    # Assert
    assert (r.returncode, grant["state"], grant["name"]) == (
        0,
        "approved",
        "tmp-token.gpg",
    )


def test_grant_wait_exits_6_at_its_timeout_and_leaves_the_grant_open(stored):
    # Arrange
    grant_id = stored.cli("request", "tmp-token", "--reason", REASON).stdout
    grant_id = grant_id.decode().strip()
    # Act
    r = stored.cli("grant-wait", grant_id, "--interval", "2", "--timeout", "3s")
    after = stored.cli("grant-status", "--json")
    # Assert
    assert (
        r.returncode,
        r.stdout.decode().strip(),
        json.loads(after.stdout)[0]["state"],
    ) == (
        6,
        "pending",
        "pending",
    )


def test_grant_wait_for_an_unknown_grant_exits_1(stored):
    # Arrange
    target = "g-20990101000000-00000000"
    # Act
    r = stored.cli("grant-wait", target)
    # Assert
    assert (r.returncode, r.stdout, "no grant" in r.stderr.decode()) == (1, b"", True)


def test_a_too_short_interval_is_a_usage_error(stored):
    # Arrange
    args = ("grant-wait", "tmp-token", "--interval", "1")
    # Act
    r = stored.cli(*args)
    # Assert
    assert (r.returncode, r.stdout) == (2, b"")


# --------------------------------------------------------- the wait loop
class _Keeper:
    """A keeper as ``op(name, **fields)``: answers from a script of states,
    or raises while ``down`` is set."""

    def __init__(self, states, down: float = 0.0):
        self.states = list(states)
        self.calls = 0
        self.down_until = down
        self.now = 0.0

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def __call__(self, op, **fields):
        self.calls += 1
        if self.now < self.down_until:
            raise OSError("relay unreachable")
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        grant = {
            "id": "g-1",
            "name": "tmp-token.gpg",
            "state": state,
            "seconds_left": 60,
            "close_reason": "",
            "requested_at": "2026-01-01T00:00:00Z",
        }
        return {"grants": [grant]}


def test_the_wait_rides_out_a_short_keeper_outage():
    # Arrange
    keeper = _Keeper(["pending", "approved"], down=30)
    # Act
    grant = wait_for_grant(
        keeper, "g-1", interval_s=5, clock=keeper.clock, sleep=keeper.sleep
    )
    # Assert
    assert (grant["state"], keeper.calls) == ("approved", 8)


def test_the_wait_gives_up_when_the_keeper_stays_unreachable():
    # Arrange
    keeper = _Keeper(["pending"], down=10 * ERROR_PATIENCE_S)
    # Act
    # Assert
    with pytest.raises(SecretError, match="did not answer"):
        wait_for_grant(
            keeper, "g-1", interval_s=5, clock=keeper.clock, sleep=keeper.sleep
        )


def test_the_wait_prints_a_refused_answer_as_soon_as_it_is_noted(capsys):
    # Arrange
    note = {"at": "t", "event": "refused", "reason": "totp: wrong or expired"}
    views = [[], [note], [note]]
    states = ["pending", "pending", "denied"]

    def op(name, **fields):
        return {
            "grants": [
                {
                    "id": "g-1",
                    "name": "tmp-token.gpg",
                    "state": states.pop(0),
                    "seconds_left": 60,
                    "close_reason": "",
                    "requested_at": "2026-01-01T00:00:00Z",
                    "notes": views.pop(0),
                }
            ]
        }

    # Act
    wait_for_grant(op, "g-1", interval_s=0, sleep=lambda s: None)
    err = capsys.readouterr().err
    # Assert
    assert err.count("g-1: refused: totp: wrong or expired") == 1
