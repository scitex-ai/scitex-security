"""scitex_security.secret._grant_broker: reaching the keeper through the
relay, and who a caller is.

A REAL keeper process and the real forced command (run directly instead of
through ssh). The review's attacks are replayed here and must fail: one
host reading another's grant, a client name written into the request, and
administrator operations sent from a client. No mocks; dummy secrets only.
"""

from __future__ import annotations

import io
import json
import os
import pwd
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
    SECRET,
    ge,
    refusal_text,
)
from _grant_keeper_fixtures import keeper, start_keeper  # noqa: F401

from scitex_security.secret._grant_broker import _answer
from scitex_security.secret._grant_client import call, relay
from scitex_security.secret._use_policy import policy_path

REASON = "rotate the dummy record"

ME = pwd.getpwuid(os.getuid()).pw_name


class Remote:
    """A fleet host: no socket, only its relay command. Here the forced
    command is run directly instead of through ssh; ``client`` is what the
    keeper's administrator wrote next to that host's key."""

    def __init__(self, keeper, client: str, sock=None):
        self.keeper = keeper
        self.command = [
            sys.executable,
            "-m",
            "scitex_security",
            "secret",
            "relay-grants",
            "--socket",
            str(sock or keeper.sock),
            "--client",
            client,
        ]
        self.env = keeper.ge.env(keeper.ge.agent_home, agent="agent-a")
        self.env["SCITEX_SECURITY_GRANTS_RELAY"] = " ".join(self.command)

    def cli(self, *args, agent: str = "agent-a", data: bytes = b""):
        env = dict(self.env, SCITEX_SECURITY_AGENT_ID=agent)
        return self.keeper.ge.cli(*args, env=env, data=data)

    def raw(self, message: dict) -> dict:
        """Send any JSON line through the forced command, as an attacker who
        controls the remote side could."""
        r = subprocess.run(
            self.command,
            input=json.dumps(message).encode() + b"\n",
            capture_output=True,
            env=self.env,
            timeout=60,
        )
        return json.loads(r.stdout.splitlines()[0])


@pytest.fixture
def fleet(ge, start_keeper):
    """A keeper that treats this test's Unix user as the relay account, a
    stored secret, and two fleet hosts with their own client names."""
    ge.put("tmp-token.gpg")
    ge.put("tmp-other.gpg")
    keeper = start_keeper("--relay-user", ME)
    return keeper, Remote(keeper, "host-a"), Remote(keeper, "host-b")


def test_capability_discovery_only_lists_opted_in_use_only_entries_for_calling_host(
    ge, start_keeper
):
    # Arrange
    ge.write_config(
        discoverable={
            "host-a": {
                "tmp-token": "Read the dummy service status",
                "tmp-release": "A release-enabled entry",
                "tmp-forbidden-token": "A denied entry",
                "tmp-missing": "An entry with no stored value",
            },
            "host-b": {"tmp-other": "Read the other service status"},
        }
    )
    policy = json.dumps(
        {
            "release": "never",
            "http": {
                "upstream": "https://example.invalid",
                "header": "Authorization: Bearer {secret}",
                "allow": ["GET /status"],
            },
        }
    )
    for name in (
        "tmp-token.gpg",
        "tmp-forbidden-token.gpg",
        "tmp-other.gpg",
        "tmp-hidden.gpg",
    ):
        ge.put(name)
        policy_path(ge.store, name).write_text(policy)
    ge.put("tmp-release.gpg")
    keeper = start_keeper("--relay-user", ME)
    client = Remote(keeper, "host-a")

    # Act
    result = client.cli("list-capabilities", "--json")

    # Assert
    reported = (
        json.loads(result.stdout) if result.returncode == 0 else result.stderr.decode()
    )
    assert (result.returncode, reported, ge.asked()) == (
        0,
        [{"name": "tmp-token.gpg", "description": "Read the dummy service status"}],
        [],
    )


def _approve(keeper, index: int = 0) -> None:
    notice = keeper.ge.asked()[index]
    keeper.ge.answer(notice, f"OK {keeper.ge.code_in(notice)}")


def test_a_host_works_through_the_relay_and_the_question_names_that_host(fleet):
    # Arrange
    keeper, host_a, _host_b = fleet
    asked = host_a.cli("request", "tmp-token", "--reason", REASON)
    question = keeper.ge.asked()[0].read_text()
    _approve(keeper)
    # Act
    status = json.loads(host_a.cli("grant-status", "--json").stdout)
    got = host_a.cli("read-granted", "tmp-token")
    # Assert
    assert (
        asked.returncode,
        "its own keeper" in asked.stderr.decode(),
        "asked from host-a" in question,
        (status[0]["state"], status[0]["client"]),
        (got.returncode, got.stdout),
    ) == (0, False, True, ("approved", "host-a"), (0, SECRET))


def test_another_host_cannot_read_a_grant_by_sending_the_same_agent_name(fleet):
    # Arrange: K1. host-a's grant is approved; host-b is compromised and asks
    # under host-a's agent name.
    keeper, host_a, host_b = fleet
    host_a.cli("request", "tmp-token", "--reason", REASON, agent="agent-a")
    _approve(keeper)
    host_a.cli("grant-status")
    # Act
    stolen = host_b.cli("read-granted", "tmp-token", agent="agent-a")
    seen = host_b.cli("grant-status", "--all", "--everyone", "--json")
    revoked = host_b.cli("revoke", "tmp-token")
    still = host_a.cli("read-granted", "tmp-token")
    # Assert
    assert (
        (stolen.returncode, stolen.stdout),
        json.loads(seen.stdout),
        revoked.stdout.strip(),
        still.stdout,
    ) == ((1, b""), [], b"0", SECRET)


def test_a_client_name_written_into_the_request_is_replaced_by_the_relay(fleet):
    # Arrange: K1. host-b sends host-a's name in every field it can.
    keeper, host_a, host_b = fleet
    host_a.cli("request", "tmp-token", "--reason", REASON)
    _approve(keeper)
    host_a.cli("grant-status")
    forged = {
        "v": 2,
        "op": "read",
        "agent": "agent-a",
        "name": "tmp-token",
        "client": "host-a",
        "host": "host-a",
        "uid": 0,
    }
    # Act
    answer = host_b.raw(forged)
    # Assert
    assert (answer["ok"], "secret_b64" in answer, answer["error"]) == (
        False,
        False,
        "no approved grant for 'tmp-token.gpg': no grant",
    )


def test_a_client_name_from_anyone_but_the_relay_account_is_refused(keeper):
    # Arrange: this keeper has no relay account; a local caller claims one.
    keeper.store()
    message = {
        "op": "request",
        "agent": "agent-a",
        "name": "tmp-token",
        "reason": REASON,
        "client": "host-a",
    }
    # Act
    text = refusal_text(call, keeper.sock, message)
    # Assert
    assert (text, keeper.ge.asked()) == (
        f"Unix user {os.getuid()} may not name a client: it is not a "
        "relay account of this keeper",
        [],
    )


def test_a_keeper_that_does_not_know_the_relay_account_refuses_every_host(keeper):
    # Arrange: R1. relay_users is empty (or names the wrong account), so the
    # relay's own account is an ordinary caller. It must fail closed: the
    # hosts must not all become one caller.
    keeper.store()
    host_a = Remote(keeper, "host-a")
    # Act
    answer = host_a.raw(
        {
            "v": 2,
            "op": "request",
            "agent": "agent-a",
            "name": "tmp-token",
            "reason": REASON,
        }
    )
    # Assert
    assert (answer["ok"], "may not name a client" in answer["error"]) == (
        False,
        True,
    )


@pytest.mark.parametrize(
    "said",
    [
        {"ok": True, "grants": []},
        {"ok": True, "grants": [], "client": "host-b"},
        {"ok": True, "grants": [], "client": ""},
    ],
)
def test_the_relay_passes_nothing_on_unless_the_keeper_bound_its_client(said):
    # Arrange: R1, the relay's own check. Something answers on the socket
    # as a keeper that ignored (or changed) the client name.
    sockdir = Path(tempfile.mkdtemp(prefix="sg-", dir="/tmp"))
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sockdir / "k.sock"))
    server.listen(1)

    def answer_once():
        conn, _ = server.accept()
        with conn:
            conn.recv(65536)
            conn.sendall(json.dumps(said).encode() + b"\n")

    thread = threading.Thread(target=answer_once, daemon=True)
    thread.start()
    out = io.BytesIO()
    # Act
    relay(
        sockdir / "k.sock",
        io.BytesIO(b'{"v": 2, "op": "status", "agent": "agent-a"}\n'),
        out,
        client="host-a",
    )
    thread.join(5)
    server.close()
    shutil.rmtree(sockdir, ignore_errors=True)
    # Assert
    assert json.loads(out.getvalue()) == {
        "ok": False,
        "error": "the keeper did not bind this request to client 'host-a': "
        "nothing was passed on",
        "notes": ["  on the keeper: is this account in secret_grants.relay_users?"],
        "code": 1,
    }


def test_the_socket_refuses_an_admin_operation_from_a_uid_that_is_not_admin(ge):
    # Arrange: the keeper's decision at the socket itself (SO_PEERCRED), for
    # a local Unix user that is neither administrator nor relay. This test's
    # own uid plays that user: the administrators are root only.
    ge.put("tmp-token.gpg")
    engine = ge.engine()
    before = (ge.store / "tmp-token.gpg").read_bytes()
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    message = {"v": 2, "op": "retire", "agent": "agent-a", "name": "tmp-token"}
    theirs.sendall(json.dumps(message).encode() + b"\n")
    # Act
    _answer(
        engine, ours, {"allowed": None, "relay": set(), "admin": {0}, "review": set()}
    )
    answer = json.loads(theirs.recv(65536))
    ours.close()
    theirs.close()
    # Assert
    assert (
        answer["ok"],
        answer["error"],
        (ge.store / "tmp-token.gpg").read_bytes() == before,
    ) == (
        False,
        "retire: this operation is for the operator, on the keeper host itself",
        True,
    )


@pytest.mark.parametrize(
    "message",
    [
        {"op": "put", "name": "tmp-token", "ciphertext_b64": "AAAA", "replace": True},
        {"op": "retire", "name": "tmp-token"},
        {"op": "history", "limit": 10},
        {"op": "dump-everything"},
    ],
)
def test_the_relay_passes_only_client_operations(fleet, message):
    # Arrange: K2.
    keeper, _host_a, host_b = fleet
    before = (keeper.ge.store / "tmp-token.gpg").read_bytes()
    # Act
    answer = host_b.raw(dict(message, v=2, agent="agent-a"))
    # Assert
    assert (
        answer["ok"],
        answer["error"],
        (keeper.ge.store / "tmp-token.gpg").read_bytes() == before,
    ) == (False, f"{message['op']}: not available through the relay", True)


def test_the_keeper_itself_refuses_admin_operations_from_the_relay_account(fleet):
    # Arrange: K2, second line of defence: something running as the relay
    # account talks to the socket directly, without the relay's filter.
    keeper, _host_a, _host_b = fleet
    message = {
        "op": "retire",
        "name": "tmp-token",
        "agent": "agent-a",
        "client": "host-b",
    }
    # Act
    text = refusal_text(call, keeper.sock, message)
    # Assert
    assert (text, (keeper.ge.store / "tmp-token.gpg").is_file()) == (
        "retire: not available through the relay",
        True,
    )


def test_the_relay_account_must_say_which_client_it_speaks_for(fleet):
    # Arrange
    keeper, _host_a, _host_b = fleet
    message = {"op": "status", "agent": "agent-a"}
    # Act
    text = refusal_text(call, keeper.sock, message)
    # Assert
    assert text.startswith("bad client name")


def test_revoke_all_through_the_relay_closes_only_that_hosts_grants(fleet):
    # Arrange: K2.
    keeper, host_a, host_b = fleet
    host_a.cli("request", "tmp-token", "--reason", REASON)
    host_b.cli("request", "tmp-other", "--reason", REASON)
    # Act
    closed = host_b.cli("revoke", "--all", "--yes")
    left = json.loads(host_a.cli("grant-status", "--json").stdout)
    # Assert
    assert (closed.stdout.strip(), [g["name"] for g in left]) == (
        b"1",
        ["tmp-token.gpg"],
    )


def test_a_local_user_who_is_not_an_administrator_cannot_store(ge, start_keeper):
    # Arrange: K2 on the keeper host. The only administrator is root here, so
    # this test's own user is an ordinary client.
    from scitex_security.secret._grant_ops import dispatch

    ge.put("tmp-token.gpg")
    engine = ge.engine()
    before = (ge.store / "tmp-token.gpg").read_bytes()
    # Act
    text = refusal_text(
        dispatch,
        engine,
        "put",
        {"name": "tmp-token", "ciphertext_b64": "AAAA", "replace": True},
        CALLER,
    )
    # Assert
    assert (
        text,
        (ge.store / "tmp-token.gpg").read_bytes() == before,
        engine.state.read_audit()[-1]["event"],
    ) == (
        "put: this operation is for the operator, on the keeper host itself",
        True,
        "operation-refused",
    )


def test_a_relay_that_cannot_reach_the_keeper_refuses_in_the_protocol(keeper):
    # Arrange
    remote = Remote(keeper, "host-a", sock=keeper.sockdir / "nobody.sock")
    # Act
    r = remote.cli("read-granted", "tmp-token")
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "cannot reach the keeper at" in r.stderr.decode(),
    ) == (1, b"", True)


def test_the_relay_passes_refusals_through_unchanged(fleet):
    # Arrange
    _keeper, host_a, _host_b = fleet
    # Act
    r = host_a.cli("request", "prod-token", "--reason", REASON)
    # Assert
    assert (r.returncode, r.stdout, r.stderr.decode().splitlines()[0]) == (
        1,
        b"",
        "request refused: 'prod-token.gpg' is not on the requestable list",
    )


def test_the_keeper_refuses_to_start_on_a_broken_audit_log(ge):
    # Arrange
    engine = ge.engine()
    with engine.state.locked():
        engine.state.audit("requested", 1000.0)
        engine.state.audit("approved", 1001.0)
    lines = engine.state.audit_path.read_text().splitlines()
    engine.state.audit_path.write_text(lines[1] + "\n")
    sockdir = Path(tempfile.mkdtemp(prefix="sg-", dir="/tmp"))
    # Act
    r = ge.cli("serve-grants", "--socket", str(sockdir / "k.sock"))
    shutil.rmtree(sockdir, ignore_errors=True)
    # Assert
    assert (r.returncode, "is broken at record 1" in r.stderr.decode()) == (1, True)
