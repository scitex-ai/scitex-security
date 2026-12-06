"""Agent-blind use through a REAL keeper process: the CLI an agent types,
the relay a fleet host uses, the local base URL for SDKs, and what an old
client is told.

The keeper holds the keeper keyring; the agent runs the real CLI with a
keyring that has no restricted key; the upstream is a real HTTPS server
with its own CA. No mocks; dummy secrets only, never printed.
"""

from __future__ import annotations

import json
import os
import pwd
import socket
import subprocess
import sys
import time
import urllib.request

import pytest
from _grant_fixtures import ge  # noqa: F401
from _grant_keeper_fixtures import keeper, start_keeper  # noqa: F401
from _use_fixtures import store
from _use_upstream import TOKEN, contains_token, http_policy, upstreams  # noqa: F401

NAME = "tmp-api"
REASON = "update the dummy record"
ME = pwd.getpwuid(os.getuid()).pw_name


def _configure(ge, ca) -> None:
    ge.write_config(
        upstream_ca_file=str(ca.pem),
        upstream_private_ok=["127.0.0.1/32", "::1/128"],
        http_timeout="3s",
    )


@pytest.fixture
def blind_keeper(ge, upstreams, start_keeper):
    """(keeper, good): a keeper process trusting the test CA, and a
    use-only secret stored by the operator through the real CLI."""
    ca, good, *_ = upstreams
    _configure(ge, ca)
    k = start_keeper()
    policy = ge.root / "policy.json"
    policy.write_text(json.dumps(http_policy(good.port)))
    stored = k.agent(
        "encrypt", "--restricted", "-t", f"{NAME}.gpg", "--policy", str(policy),
        data=TOKEN,
    )  # fmt: skip
    assert stored.returncode == 0, stored.stderr.decode()[-300:]
    return k, good


def _leaks(*results) -> bool:
    return any(contains_token(r.stdout) or contains_token(r.stderr) for r in results)


def test_an_agent_uses_the_secret_through_the_cli_and_never_sees_it(blind_keeper):
    # Arrange
    k, good = blind_keeper
    before = k.agent("exec-http", NAME, "GET", "/zones/z1")
    asked = k.agent("request", NAME, "--reason", REASON, "--ttl", "10m")
    k.approve()
    # Act
    used = k.agent("exec-http", NAME, "GET", "/zones/z1?x=1", "--include")
    status = json.loads(k.agent("grant-status", "--json").stdout)
    # Assert
    assert (
        before.returncode,
        "secret request tmp-api" in before.stderr.decode(),
        asked.returncode,
        (used.returncode, used.stdout),
        "HTTP 200" in used.stderr.decode(),
        (status[0]["uses"], "never receives the value" in status[0]["use"]),
        len(good.seen()),
        _leaks(before, asked, used),
    ) == (3, True, 0, (0, b'{"zone": "z1"}'), True, (1, True), 1, False)


def test_the_operator_is_told_the_allowed_use_in_the_question(blind_keeper):
    # Arrange
    k, good = blind_keeper
    # Act
    k.agent("request", NAME, "--reason", REASON)
    question = k.ge.asked()[0].read_text()
    # Assert
    assert (
        f"https://localhost:{good.port}/api/v1" in question,
        "GET /zones/*" in question,
        "USE ONLY" in question,
    ) == (True, True, True)


def test_read_granted_of_a_use_only_secret_is_refused_by_the_keeper(blind_keeper):
    # Arrange
    k, _ = blind_keeper
    k.agent("request", NAME, "--reason", REASON)
    k.approve()
    k.agent("grant-status")
    # Act
    got = k.agent("read-granted", NAME)
    # Assert
    assert (got.returncode, got.stdout, "use-only" in got.stderr.decode()) == (
        1,
        b"",
        True,
    )


def test_the_keepers_audit_log_records_the_use_without_the_token(blind_keeper):
    # Arrange
    k, _ = blind_keeper
    k.agent("request", NAME, "--reason", REASON)
    k.approve()
    # Act
    k.agent("exec-http", NAME, "GET", "/echo/headers")
    raw = (k.ge.state / "audit.jsonl").read_bytes()
    # Assert
    used = [json.loads(line) for line in raw.splitlines() if b'"used"' in line]
    assert (
        [(r["method"], r["path"], r["status"]) for r in used],
        used[0]["echoes_removed"] >= 1,
        contains_token(raw),
    ) == ([("GET", "/api/v1/echo/headers", 200)], True, False)


def test_the_local_base_url_forwards_through_the_keeper(blind_keeper):
    # Arrange
    k, _ = blind_keeper
    k.agent("request", NAME, "--reason", REASON)
    k.approve()
    proxy = subprocess.Popen(
        [sys.executable, "-m", "scitex_security", "secret", "serve-proxy", NAME],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=k.agent_env,
    )
    try:
        base = proxy.stdout.readline().decode().strip()
        # Act
        with urllib.request.urlopen(f"{base}/echo/headers", timeout=20) as r:
            body, code = r.read(), r.status
        try:
            urllib.request.urlopen(f"{base}/other", timeout=20)
            refused = None
        except urllib.error.HTTPError as exc:
            refused = exc.code
    finally:
        proxy.terminate()
        proxy.wait(timeout=10)
    # Assert
    assert (code, b"Accept-Encoding" in body, contains_token(body), refused) == (
        200,
        True,
        False,
        400,
    )


# ---------------------------------------------------------------- relay
class Remote:
    """A fleet host reaching the keeper only through its forced command."""

    def __init__(self, keeper, client: str):
        self.keeper = keeper
        self.command = [
            sys.executable, "-m", "scitex_security", "secret", "relay-grants",
            "--socket", str(keeper.sock), "--client", client,
        ]  # fmt: skip
        self.env = keeper.ge.env(keeper.ge.agent_home, agent="agent-a")
        self.env["SCITEX_SECURITY_GRANTS_RELAY"] = " ".join(self.command)

    def cli(self, *args):
        return self.keeper.ge.cli(*args, env=self.env)

    def raw(self, message: dict) -> dict:
        r = subprocess.run(
            self.command,
            input=json.dumps(message).encode() + b"\n",
            capture_output=True,
            env=self.env,
            timeout=60,
        )
        return json.loads(r.stdout.splitlines()[0])


@pytest.fixture
def fleet(ge, upstreams, start_keeper):
    ca, good, *_ = upstreams
    _configure(ge, ca)
    store(ge, ge.engine(), NAME, TOKEN, http_policy(good.port))
    k = start_keeper("--relay-user", ME)
    return k, good, Remote(k, "host-a"), Remote(k, "host-b")


def test_a_fleet_host_uses_the_secret_through_the_relay_and_no_other_host_can(
    fleet,
):
    # Arrange
    k, good, host_a, host_b = fleet
    host_a.cli("request", NAME, "--reason", REASON)
    k.approve()
    # Act
    mine = host_a.cli("exec-http", NAME, "GET", "/zones/z9")
    theirs = host_b.cli("exec-http", NAME, "GET", "/zones/z9")
    # Assert
    assert (
        (mine.returncode, mine.stdout),
        theirs.returncode,
        len(good.seen()),
        _leaks(mine, theirs),
    ) == ((0, b'{"zone": "z9"}'), 3, 1, False)


def test_an_old_client_through_the_relay_is_told_to_upgrade(fleet):
    # Arrange
    _, good, host_a, _ = fleet
    # Act
    answer = host_a.raw({"v": 1, "op": "status", "agent": "agent-a"})
    # Assert
    assert (
        answer["ok"],
        "protocol 1" in answer["error"],
        any("update scitex-security" in n for n in answer["notes"]),
    ) == (False, True, True)


def test_an_old_client_on_the_socket_is_told_to_upgrade(blind_keeper):
    # Arrange
    k, _ = blind_keeper
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(20)
    conn.connect(str(k.sock))
    # Act
    conn.sendall(b'{"v": 1, "op": "status", "agent": "agent-a"}\n')
    deadline, data = time.monotonic() + 20, b""
    while b"\n" not in data and time.monotonic() < deadline:
        data += conn.recv(65536)
    conn.close()
    answer = json.loads(data)
    # Assert
    assert (
        answer["ok"],
        "speaks protocol 2" in answer["error"],
        any("0.7.0" in n for n in answer["notes"]),
    ) == (False, True, True)


@pytest.fixture
def as_agent(blind_keeper):
    """This process as the agent: its keyring, the keeper's socket."""
    k, _ = blind_keeper
    saved = dict(os.environ)
    os.environ.update(k.agent_env)
    try:
        yield k
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_the_python_api_says_when_there_is_no_grant_then_works(as_agent):
    # Arrange
    from scitex_security.secret import NoGrantError, use

    k = as_agent
    try:
        use.http(NAME, "GET", "/zones/z1")
        missing = None
    except NoGrantError as exc:
        missing = exc
    # Act
    grant = use.request(NAME, reason=REASON, ttl="10m")
    k.approve()
    r = use.http(NAME, "GET", "/zones/z2", headers={"Accept": "application/json"})
    # Assert
    assert (
        missing is not None and "secret request tmp-api" in " ".join(missing.notes),
        grant["state"],
        (r.status, r.json(), r.header("content-type")),
        [g["uses"] for g in use.status()],
    ) == (True, "pending", (200, {"zone": "z2"}, "application/json"), [1])


def test_the_keeper_itself_refuses_to_release_a_use_only_secret(blind_keeper):
    # Arrange: a raw protocol request, no client code involved
    k, _ = blind_keeper
    k.agent("request", NAME, "--reason", REASON)
    k.approve()
    k.agent("grant-status")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(30)
    conn.connect(str(k.sock))
    # Act
    conn.sendall(
        json.dumps({"v": 2, "op": "read", "agent": "agent-a", "name": NAME}).encode()
        + b"\n"
    )
    data = b""
    while b"\n" not in data:
        data += conn.recv(65536)
    conn.close()
    answer = json.loads(data)
    audit = (k.ge.state / "audit.jsonl").read_text().splitlines()
    # Assert: the refusal and its record come from the keeper process
    assert (
        answer["ok"],
        "secret_b64" in answer,
        json.loads(audit[-1])["event"],
        "use only" in json.loads(audit[-1])["reason"],
    ) == (False, False, "read-refused", True)
