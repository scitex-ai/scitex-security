"""scitex_security.secret._grant_client: the operator console's forced command.

``secret relay-review`` is run as the real CLI (as sshd would run it) against
a real keeper socket answered by the real broker with this process's uid as
the review account. No mocks; dummy secrets only.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    app_code,
    ge,
    stored,
    two_factor,
)

from scitex_security.secret._grant_broker import _answer

REASON = "rotate the dummy record"


class ReviewKeeper:
    """A socket whose peer (this uid) is a review account of ``engine``."""

    def __init__(self, env, engine, relay_role: bool = False):
        # A Unix socket path must be short: like the keeper fixtures, in /tmp.
        self.sockdir = Path(tempfile.mkdtemp(prefix="rv-", dir="/tmp"))
        self.path = self.sockdir / "review.sock"
        self.env = env.env(env.agent_home)
        uid = os.getuid()
        self.roles = {
            "allowed": None,
            "relay": {uid} if relay_role else set(),
            "admin": set(),
            "review": set() if relay_role else {uid},
        }
        self.engine = engine
        self.seen: list = []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen()
        self.server.settimeout(0.1)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop.is_set():
            try:
                peer, _ = self.server.accept()
            except TimeoutError:
                continue
            with peer:
                _answer(self.engine, _Recording(peer, self.seen), self.roles)

    def send(self, message, *flags) -> dict:
        line = message if isinstance(message, bytes) else json.dumps(message).encode()
        done = subprocess.run(
            [sys.executable, "-m", "scitex_security", "secret", "relay-review",
             "--socket", str(self.path), *flags],
            input=line + b"\n",
            capture_output=True,
            env=self.env,
            timeout=60,
        )
        return json.loads(done.stdout.splitlines()[0])

    def close(self) -> None:
        self.stop.set()
        self.thread.join(timeout=2)
        self.server.close()
        shutil.rmtree(self.sockdir, ignore_errors=True)


class _Recording:
    """The accepted connection, noting each line the keeper received."""

    def __init__(self, conn, seen: list):
        self._conn, self._seen = conn, seen

    def recv(self, size: int) -> bytes:
        block = self._conn.recv(size)
        if block:
            self._seen.append(json.loads(block.split(b"\n", 1)[0]))
        return block

    def __getattr__(self, name):
        return getattr(self._conn, name)


@pytest.fixture
def console(two_factor):
    env, engine, channel, clock = two_factor
    keeper = ReviewKeeper(env, engine)
    yield keeper, engine, clock
    keeper.close()


def test_relay_review_lists_and_approves_with_the_authenticator_code(console):
    # Arrange
    keeper, engine, clock = console
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    listed = keeper.send({"v": 2, "op": "review.pending", "agent": "operator-1"})
    # Act
    answer = keeper.send(
        {"v": 2, "op": "review.approve", "agent": "operator-1",
         "grant_id": grant.id, "totp": app_code(clock)}
    )
    # Assert
    assert ([g["id"] for g in listed["grants"]], answer["state"]) == (
        [grant.id],
        "approved",
    )


@pytest.mark.parametrize("op", ["request", "read", "status", "put", "history", ""])
def test_relay_review_passes_only_review_operations(console, op):
    # Arrange
    keeper, _, _ = console
    # Act
    answer = keeper.send({"v": 2, "op": op, "agent": "operator-1", "name": "tmp-token"})
    # Assert
    assert (answer["ok"], "not available through the review relay" in answer["error"],
            keeper.seen) == (False, True, [])


def test_a_pending_only_login_learns_the_ids_and_nothing_else(console):
    # Arrange
    keeper, engine, _ = console
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    # Act
    answer = keeper.send(
        {"v": 2, "op": "review.pending", "agent": "notifier"}, "--pending-only"
    )
    # Assert
    assert answer == {"ok": True, "grants": [{"id": grant.id}]}


def test_a_pending_only_login_gets_an_empty_list_when_nothing_waits(console):
    # Arrange
    keeper, _, _ = console
    # Act
    answer = keeper.send({"v": 2, "op": "review.pending"}, "--pending-only")
    # Assert
    assert answer == {"ok": True, "grants": []}


@pytest.mark.parametrize("op", ["review.approve", "review.deny", "read", ""])
def test_a_pending_only_login_can_neither_approve_nor_refuse(console, op):
    # Arrange
    keeper, engine, clock = console
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    # Act
    answer = keeper.send(
        {"v": 2, "op": op, "agent": "notifier", "grant_id": grant.id,
         "totp": app_code(clock)},
        "--pending-only",
    )
    # Assert
    assert (answer["ok"], keeper.seen, engine.status(CALLER)[0].state) == (
        False,
        [],
        "pending",
    )


def test_a_pending_only_login_does_not_see_the_keepers_error_text(two_factor):
    # Arrange: the keeper does not know this login as a review account.
    env, engine, _, _ = two_factor
    keeper = ReviewKeeper(env, engine, relay_role=True)
    try:
        # Act
        answer = keeper.send({"v": 2, "op": "review.pending"}, "--pending-only")
    finally:
        keeper.close()
    # Assert
    assert answer == {
        "ok": False,
        "error": "the keeper did not list the pending requests",
    }


def test_relay_review_drops_every_field_it_does_not_know(console):
    # Arrange
    keeper, engine, _ = console
    engine.request("tmp-token", REASON, "2m", CALLER)
    message = {"v": 2, "op": "review.pending", "agent": "operator-1",
               "client": "host-a", "name": "tmp-token", "all": True}
    # Act
    keeper.send(message)
    # Assert
    assert sorted(keeper.seen[-1]) == ["agent", "op", "v"]


def test_relay_review_refuses_a_line_that_is_not_a_json_object(console):
    # Arrange
    keeper, _, _ = console
    # Act
    answer = keeper.send(b"[1, 2]")
    # Assert
    assert (answer["ok"], answer["error"]) == (False, "the request is not a JSON object")


def test_relay_review_to_a_keeper_that_does_not_know_the_account_approves_nothing(
    two_factor,
):
    # Arrange: the same login, but the keeper lists it as a relay account.
    env, engine, _, clock = two_factor
    keeper = ReviewKeeper(env, engine, relay_role=True)
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    try:
        # Act
        answer = keeper.send(
            {"v": 2, "op": "review.approve", "agent": "operator-1",
             "grant_id": grant.id, "totp": app_code(clock)}
        )
    finally:
        keeper.close()
    # Assert
    assert (answer["ok"], engine.status(CALLER)[0].state) == (False, "pending")
