"""scitex_security.secret._grant_broker: the keeper on a Unix socket.

A REAL keeper process holds the keeper keyring; the client is the real CLI
run with the AGENT keyring, which has no restricted key. The operator's
mail is the command channel's helper program. No mocks; dummy secrets only.
A test that checks several facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    SECRET,
    ge,
    refusal_text,
)
from _grant_keeper_fixtures import keeper, start_keeper  # noqa: F401

from scitex_security.secret._grant_client import call

REASON = "rotate the dummy record"


def test_an_agent_reads_the_secret_only_between_the_ok_and_nothing_before(keeper):
    # Arrange
    stored = keeper.store()
    asked = keeper.agent("request", "tmp-token", "--reason", REASON, "--ttl", "30m")
    early = keeper.agent("read-granted", "tmp-token")
    keeper.approve()
    # Act
    status = json.loads(keeper.agent("grant-status", "--json").stdout)
    late = keeper.agent("read-granted", "tmp-token")
    # Assert
    assert (
        stored.returncode,
        asked.returncode,
        asked.stdout.decode().strip() == status[0]["id"],
        (early.returncode, early.stdout),
        status[0]["state"],
        (late.returncode, late.stdout),
    ) == (0, 0, True, (1, b""), "approved", (0, SECRET))


def test_the_agents_own_keyring_cannot_open_the_restricted_ciphertext(keeper):
    # Arrange
    keeper.store()
    ciphertext = keeper.ge.store / "tmp-token.gpg"
    # Act
    direct = subprocess.run(
        ["gpg", "--batch", "--decrypt", str(ciphertext)],
        capture_output=True,
        env=keeper.agent_env,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    # Assert
    assert (ciphertext.is_file(), direct.returncode != 0, direct.stdout) == (
        True,
        True,
        b"",
    )


def test_the_secret_stops_coming_when_the_granted_time_is_over(keeper):
    # Arrange
    keeper.store()
    # 15s: a loaded host takes seconds to start each CLI process.
    keeper.agent("request", "tmp-token", "--reason", REASON, "--ttl", "15s")
    keeper.approve()
    during = keeper.agent("read-granted", "tmp-token")
    time.sleep(15.2)
    # Act
    after = keeper.agent("read-granted", "tmp-token")
    # Assert
    assert (
        during.stdout,
        (after.returncode, after.stdout),
        "is expired (ttl elapsed)" in after.stderr.decode(),
    ) == (SECRET, (1, b""), True)


def test_another_agent_name_on_the_same_socket_reads_nothing(keeper):
    # Arrange
    keeper.store()
    keeper.agent("request", "tmp-token", "--reason", REASON)
    keeper.approve()
    # Act
    other = keeper.agent("read-granted", "tmp-token", agent="agent-b")
    # Assert
    assert (other.returncode, other.stdout) == (1, b"")


def test_revoke_closes_an_approved_grant(keeper):
    # Arrange
    keeper.store()
    keeper.agent("request", "tmp-token", "--reason", REASON)
    keeper.approve()
    keeper.agent("grant-status")
    # Act
    revoked = keeper.agent("revoke", "tmp-token", agent="someone-else")
    after = keeper.agent("read-granted", "tmp-token")
    # Assert
    assert (revoked.stdout.strip(), after.returncode, after.stdout) == (b"1", 1, b"")


def test_the_keeper_takes_the_unix_user_from_the_kernel_not_the_message(keeper):
    # Arrange
    keeper.store()
    message = {
        "op": "request",
        "agent": "agent-a",
        "name": "tmp-token",
        "reason": REASON,
        "uid": 0,
        "pid": 1,
    }
    # Act
    grant = call(keeper.sock, message)["grant"]
    # Assert
    assert (grant["uid"], grant["state"]) == (os.getuid(), "pending")


def test_a_unix_user_that_is_not_allowed_is_turned_away(start_keeper):
    # Arrange
    keeper = start_keeper("--allow-uid", str(os.getuid() + 1))
    # Act
    r = keeper.agent("grant-status")
    # Assert
    assert (r.returncode, r.stdout, r.stderr.decode().strip()) == (
        1,
        b"",
        f"Unix user {os.getuid()} may not use this keeper",
    )


def test_a_ciphertext_the_keeper_cannot_open_is_not_stored(keeper):
    # Arrange
    keys = keeper.ge.root / "wrong-keys" / "agent"
    keys.mkdir(parents=True)
    (keys / "fingerprint").write_text(keeper.ge.agent_fpr + "\n")
    env = dict(keeper.agent_env, SCITEX_SECURITY_RESTRICTED_RECIPIENTS=str(keys.parent))
    # Act
    r = keeper.ge.cli(
        "encrypt", "--restricted", "-t", "tmp-token.gpg", env=env, data=SECRET
    )
    # Assert
    assert (
        r.returncode,
        "not encrypted to exactly the pinned keys" in r.stderr.decode(),
        (keeper.ge.store / "tmp-token.gpg").exists(),
    ) == (1, True, False)


def test_an_existing_restricted_secret_is_replaced_only_on_request(keeper):
    # Arrange
    keeper.store()
    before = (keeper.ge.store / "tmp-token.gpg").read_bytes()
    # Act
    again = keeper.store()
    unchanged = (keeper.ge.store / "tmp-token.gpg").read_bytes() == before
    replaced = keeper.store("tmp-token.gpg", "--replace")
    # Assert
    assert (
        again.returncode,
        unchanged,
        replaced.returncode,
        (keeper.ge.store / "tmp-token.gpg").read_bytes() != before,
    ) == (1, True, 0, True)


def test_retire_revokes_the_grants_and_sets_the_ciphertext_aside(keeper):
    # Arrange
    keeper.store()
    keeper.agent("request", "tmp-token", "--reason", REASON)
    keeper.approve()
    # Act
    retired = keeper.agent("retire", "tmp-token")
    after = keeper.agent("read-granted", "tmp-token")
    aside = list((keeper.ge.store / ".retired").glob("tmp-token.gpg.*"))
    # Assert
    assert (
        retired.returncode,
        (after.returncode, after.stdout),
        len(aside),
        (keeper.ge.store / "tmp-token.gpg").exists(),
    ) == (0, (1, b""), 1, False)


def test_the_keepers_audit_log_records_the_whole_life_without_the_secret(keeper):
    # Arrange
    keeper.store()
    keeper.agent("request", "tmp-token", "--reason", REASON)
    keeper.approve()
    keeper.agent("read-granted", "tmp-token")
    keeper.agent("revoke", "--all", "--yes")
    # Act
    raw = (keeper.ge.state / "audit.jsonl").read_bytes()
    seen = [json.loads(line)["event"] for line in raw.splitlines()]
    # Assert
    assert (seen, b"dummy-restricted-value" in raw) == (
        ["stored", "requested", "asked", "approved", "released", "revoked"],
        False,
    )


def test_an_unknown_operation_is_refused(keeper):
    # Arrange
    message = {"op": "dump-everything", "agent": "agent-a"}
    # Act
    text = refusal_text(call, keeper.sock, message)
    # Assert
    assert text == "unknown operation 'dump-everything'"


def test_another_protocol_version_is_refused(keeper):
    # Arrange
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.connect(str(keeper.sock))
    # Act
    conn.sendall(b'{"v": 99, "op": "status", "agent": "agent-a"}\n')
    answer = json.loads(conn.makefile("rb").readline())
    conn.close()
    # Assert
    assert (answer["ok"], "protocol 2" in answer["error"]) == (False, True)


def test_garbage_on_the_socket_does_not_stop_the_keeper(keeper):
    # Arrange
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.connect(str(keeper.sock))
    conn.sendall(b"\x00\xff not json\n")
    conn.makefile("rb").readline()
    conn.close()
    # Act
    r = keeper.agent("grant-status", "--json")
    # Assert
    assert (r.returncode, r.stdout.strip()) == (0, b"[]")


def test_a_second_keeper_on_the_same_socket_refuses_to_start(keeper):
    # Arrange
    env = keeper.ge.env(keeper.ge.keeper_home, agent="keeper")
    # Act
    r = keeper.ge.cli("serve-grants", "--socket", str(keeper.sock), env=env)
    # Assert
    assert (
        r.returncode,
        "a keeper is already listening" in r.stderr.decode(),
        keeper.sock.exists(),
    ) == (1, True, True)


def test_the_keeper_refuses_to_replace_a_file_that_is_not_a_socket(ge):
    # Arrange
    path = ge.root / "precious.txt"
    path.write_text("keep me")
    # Act
    r = ge.cli("serve-grants", "--socket", str(path))
    # Assert
    assert (r.returncode, path.read_text()) == (1, "keep me")


def test_with_no_keeper_running_the_client_says_so_and_prints_nothing(ge):
    # Arrange
    env = ge.env(ge.agent_home, socket=ge.root / "nobody.sock")
    # Act
    r = ge.cli("read-granted", "tmp-token", env=env)
    # Assert
    assert (r.returncode, r.stdout, "cannot reach the keeper" in r.stderr.decode()) == (
        1,
        b"",
        True,
    )


def test_mail_plus_authenticator_approves_through_the_real_keeper(ge, start_keeper):
    # Arrange
    from scitex_security.secret._grant_factor import TotpStore, totp

    key = b"12345678901234567890"
    store = TotpStore(ge.state)
    store.enroll(secret=key)
    store.confirm(totp(key, time.time()), time.time())
    ge.write_config(factors=["code", "totp"])
    keeper = start_keeper()
    keeper.store()
    keeper.agent("request", "tmp-token", "--reason", REASON)
    notice = ge.asked()[0]
    code = ge.code_in(notice)
    ge.answer(notice, f"OK {code}")  # what a forged mail could carry
    forged = json.loads(keeper.agent("grant-status", "--json").stdout)[0]["state"]
    # Act: the operator's own answer, with the app's next code.
    ge.answer(notice, f"OK {code} {totp(key, time.time() + 30)}")
    real = json.loads(keeper.agent("grant-status", "--json").stdout)[0]["state"]
    got = keeper.agent("read-granted", "tmp-token")
    # Assert
    assert (forged, real, got.stdout) == ("pending", "approved", SECRET)


def test_the_keeper_cannot_dump_core_or_be_read_by_its_own_user(keeper):
    # Arrange: the keeper process holds decrypted values while it works
    pid = keeper.proc.pid
    # Act
    limits = Path(f"/proc/{pid}/limits").read_text()
    core = next(ln for ln in limits.splitlines() if ln.startswith("Max core file size"))
    environ = Path(f"/proc/{pid}/environ")
    # The owner of a protected proc file depends on the user namespace.
    if os.geteuid() == 0:
        environ_is_protected = environ.stat().st_uid == 0
    else:
        environ_is_protected = not os.access(environ, os.R_OK, effective_ids=True)
    # Assert core dumps are disabled and the same-UID parent is denied access.
    assert (core.split()[4:6], environ_is_protected) == (["0", "0"], True)


def test_a_user_may_hold_only_a_few_client_connections():
    # Arrange
    from scitex_security.secret._grant_broker import Admission

    admission = Admission(
        admin_uids={0}, relay_uids=(), total=16, per_user=4, reserved=4
    )
    # Act
    tickets = [admission.admit(1000) for _ in range(5)]
    # Assert
    assert [t is not None for t in tickets] == [True, True, True, True, False]


def test_administrators_keep_their_own_slots_when_clients_fill_up():
    # Arrange
    from scitex_security.secret._grant_broker import Admission

    admission = Admission(
        admin_uids={0}, relay_uids=(), total=4, per_user=4, reserved=2
    )
    for _ in range(4):
        admission.admit(1000)
    # Act
    client, operator = admission.admit(1001), admission.admit(0)
    # Assert
    assert (client, operator) == (None, ("admin", 0))


def test_a_client_that_sends_nothing_is_dropped_quickly():
    # Arrange
    from scitex_security.secret import SecretError
    from scitex_security.secret._grant_broker import _read_line

    a, b = socket.socketpair()
    started = time.monotonic()
    # Act
    try:
        _read_line(a, 1024, 15.0, first_within=0.5)
        raised = False
    except SecretError:
        raised = True
    finally:
        a.close()
        b.close()
    # Assert
    assert (raised, time.monotonic() - started < 3) == (True, True)


def _can_run_as_nobody() -> bool:
    if shutil.which("sudo") is None:
        return False
    probe = ["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-c", "pass"]
    return subprocess.run(probe, capture_output=True, timeout=20).returncode == 0


@pytest.mark.skipif(
    not _can_run_as_nobody(), reason="cannot run as another user (sudo -n)"
)
def test_idle_connections_of_another_user_cannot_lock_the_operator_out(keeper):
    # Arrange: another Unix user opens 16 connections and sends nothing
    os.chmod(keeper.sockdir, 0o711)
    os.chmod(keeper.sock, 0o666)
    code = (
        "import socket,time\nheld=[]\n"
        "for _ in range(16):\n"
        "    s=socket.socket(socket.AF_UNIX)\n"
        f"    s.connect({str(keeper.sock)!r})\n"
        "    held.append(s)\n"
        "print('holding',flush=True)\ntime.sleep(10)\n"
    )
    holder = subprocess.Popen(
        ["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd="/",
    )
    holder.stdout.readline()
    started = time.monotonic()
    # Act
    status = keeper.agent("grant-status")
    waited = time.monotonic() - started
    holder.wait(timeout=60)
    # Assert
    assert (status.returncode, waited < 5) == (0, True)
