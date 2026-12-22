"""scitex_security.secret._grant_cli: the grant commands with no keeper socket
(the calling process is its own keeper), and their stdout/stderr/exit contract.

The real CLI in a subprocess, real gpg, and the command channel's helper
program as the operator's mail; no mocks; dummy secrets only. A test that
checks several facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import json
import subprocess
import sys
from types import SimpleNamespace

import pytest
from _grant_fixtures import (  # noqa: F401
    CHANNEL_CMD,
    SECRET,
    ge,
    stored,
)
from _secret_fixtures import _run_on_pty

REASON = "rotate the dummy record"


def _approve(env) -> None:
    notice = env.asked()[0]
    env.answer(notice, f"OK {env.code_in(notice)}")


def test_request_prints_only_the_grant_id_on_stdout(stored):
    # Arrange
    args = ("request", "tmp-token", "--reason", REASON, "--ttl", "30m")
    # Act
    r = stored.cli(*args)
    grant_id = r.stdout.decode().strip()
    # Assert
    assert (
        r.returncode,
        grant_id.startswith("g-"),
        r.stdout.count(b"\n"),
        f"grant {grant_id} for tmp-token.gpg (30m) is pending" in r.stderr.decode(),
        "this process is its own keeper" in r.stderr.decode(),
        [p.stem for p in stored.asked()],
    ) == (0, True, 1, True, True, [f"secret-grant:{grant_id}"])


def test_request_json_shows_the_grant_but_never_the_code(stored):
    # Arrange
    args = ("request", "tmp-token", "--reason", REASON, "--json")
    # Act
    r = stored.cli(*args)
    grant = json.loads(r.stdout)
    code = stored.code_in(stored.asked()[0])
    # Assert
    assert (
        grant["state"],
        grant["ttl"],
        grant["reason"],
        code in r.stdout.decode() + r.stderr.decode(),
        code.replace("-", "") in r.stdout.decode() + r.stderr.decode(),
    ) == ("pending", "2h", REASON, False, False)


def test_the_whole_flow_works_without_a_keeper_socket(stored):
    # Arrange
    stored.cli("request", "tmp-token", "--reason", REASON)
    early = stored.cli("read-granted", "tmp-token")
    _approve(stored)
    # Act
    table = stored.cli("grant-status")
    late = stored.cli("read-granted", "tmp-token")
    # Assert
    assert (
        (early.returncode, early.stdout),
        " approved " in table.stdout.decode(),
        (late.returncode, late.stdout),
    ) == ((1, b""), True, (0, SECRET))


def test_read_granted_refuses_a_terminal(stored):
    # Arrange
    stored.cli("request", "tmp-token", "--reason", REASON)
    _approve(stored)
    shim = SimpleNamespace(env=stored.env(stored.keeper_home))
    # Act
    rc, tty, err = _run_on_pty(shim, "read-granted", "tmp-token")
    # Assert
    assert (rc, tty, "REFUSING to print the secret" in err) == (1, b"", True)


def test_a_name_that_is_not_requestable_exits_1_with_empty_stdout(stored):
    # Arrange
    args = ("request", "prod-token", "--reason", REASON)
    # Act
    r = stored.cli(*args)
    # Assert
    assert (r.returncode, r.stdout, r.stderr.decode().splitlines()[0]) == (
        1,
        b"",
        "request refused: 'prod-token.gpg' is not on the requestable list",
    )


def test_a_bad_duration_is_a_usage_error(stored):
    # Arrange
    args = ("request", "tmp-token", "--reason", REASON, "--ttl", "forever")
    # Act
    r = stored.cli(*args)
    # Assert
    assert (r.returncode, r.stdout, stored.asked()) == (2, b"", [])


def test_when_the_mail_is_down_the_request_fails_and_the_grant_is_closed(stored):
    # Arrange
    stored.write_config(
        channel_options={
            "trust_command_verified": True,
            "ask": [sys.executable, str(CHANNEL_CMD), "broken", str(stored.mail)],
            "replies": [sys.executable, str(CHANNEL_CMD), "replies", str(stored.mail)],
        }
    )
    # Act
    r = stored.cli("request", "tmp-token", "--reason", REASON)
    closed = json.loads(stored.cli("grant-status", "--all", "--json").stdout)
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "the ask command exited 3: dummy mail is down" in r.stderr.decode(),
        [g["state"] for g in closed],
    ) == (1, b"", True, ["failed"])


def test_grant_status_with_nothing_live_prints_nothing_on_stdout(ge):
    # Arrange
    args = ("grant-status",)
    # Act
    r = ge.cli(*args)
    # Assert
    assert (r.returncode, r.stdout, r.stderr.decode().strip()) == (
        0,
        b"",
        "no live grants (--all shows closed ones)",
    )


def test_revoke_all_needs_yes_and_dry_run_only_lists(stored):
    # Arrange
    stored.cli("request", "tmp-token", "--reason", REASON)
    # Act
    bare = stored.cli("revoke", "--all")
    look = stored.cli("revoke", "--all", "--dry-run")
    still = json.loads(stored.cli("grant-status", "--json").stdout)
    done = stored.cli("revoke", "--all", "--yes")
    # Assert
    assert (
        (bare.returncode, bare.stdout),
        look.stdout.strip(),
        "would revoke g-" in look.stderr.decode(),
        [g["state"] for g in still],
        done.stdout.strip(),
        stored.cli("grant-status").stdout,
    ) == ((2, b""), b"1", True, ["pending"], b"1", b"")


def test_encrypt_restricted_uses_only_the_keeper_key(ge):
    # Arrange
    args = ("encrypt", "--restricted", "-t", "tmp-token.gpg")
    # Act
    r = ge.cli(*args, data=SECRET)
    listing = subprocess.run(
        ["gpg", "--batch", "--list-packets", str(ge.store / "tmp-token.gpg")],
        capture_output=True,
        env=ge.env(ge.agent_home),
        stdin=subprocess.DEVNULL,
        check=False,
    ).stdout.decode(errors="replace")
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "stored restricted secret tmp-token.gpg (1 keeper key(s)" in r.stderr.decode(),
        listing.count("pubkey enc packet"),
    ) == (0, b"", True, 1)


def test_replace_without_restricted_is_a_usage_error(ge):
    # Arrange
    args = ("encrypt", "--replace", "-t", "tmp-token.gpg")
    # Act
    r = ge.cli(*args, data=SECRET)
    # Assert
    assert (r.returncode, r.stdout) == (2, b"")


def test_serve_grants_dry_run_checks_the_settings_and_exits(ge):
    # Arrange
    args = ("serve-grants", "--socket", str(ge.root / "k.sock"), "--dry-run")
    # Act
    r = ge.cli(*args)
    # Assert
    assert (
        r.returncode,
        "channel command, 2 allow pattern(s)" in r.stderr.decode(),
        (ge.root / "k.sock").exists(),
    ) == (0, True, False)


def _notice_mail(ge, **extra) -> None:
    """A mail channel in notice mode (nothing is sent: --dry-run stops first)."""
    ge.write_config(
        channel="mail",
        factors=["code", "totp"],
        channel_options={
            "address": "keeper@example.invalid",
            "operator": "operator@example.invalid",
            "password_file": str(ge.root / "no-password"),
            "smtp": {"host": "127.0.0.1", "port": 9, "security": "none"},
            "imap": {"host": "127.0.0.1", "port": 9, "security": "none"},
            "approve_url": "https://scitex.example/security/keeper/review/",
        },
        **extra,
    )


def test_serve_grants_refuses_a_notice_channel_without_a_console_account(ge):
    # Arrange
    _notice_mail(ge)
    # Act
    r = ge.cli("serve-grants", "--socket", str(ge.root / "k.sock"), "--dry-run")
    # Assert
    assert (
        r.returncode,
        "nothing could ever be approved" in r.stderr.decode(),
        "review_users" in r.stderr.decode(),
    ) == (2, True, True)


def test_serve_grants_accepts_a_notice_channel_with_a_console_account(ge):
    # Arrange: the review account must exist; this uid stands in for it.
    import os

    _notice_mail(ge, review_users=[str(os.getuid())])
    # Act
    r = ge.cli("serve-grants", "--socket", str(ge.root / "k.sock"), "--dry-run")
    # Assert: past the check, the dry run fails only at the SMTP login.
    assert (
        "nothing could ever be approved" in r.stderr.decode(),
        "mail channel" in r.stderr.decode(),
    ) == (False, True)


def test_serve_grants_without_a_socket_is_a_usage_error(ge):
    # Arrange
    args = ("serve-grants",)
    # Act
    r = ge.cli(*args)
    # Assert
    assert (r.returncode, "no socket" in r.stderr.decode()) == (2, True)


def test_serve_grants_without_a_channel_refuses_to_start(ge):
    # Arrange
    ge.write_config(channel="")
    # Act
    r = ge.cli("serve-grants", "--socket", str(ge.root / "k.sock"))
    # Assert
    assert (r.returncode, "no approval channel is configured" in r.stderr.decode()) == (
        1,
        True,
    )


def test_enroll_totp_refuses_to_show_the_secret_off_a_terminal(ge):
    # Arrange
    args = ("enroll-totp",)
    # Act
    r = ge.cli(*args)
    state = ge.cli("enroll-totp", "--dry-run").stderr.decode()
    # Assert
    assert (r.returncode, r.stdout, "authenticator: absent" in state) == (1, b"", True)


def test_enroll_totp_shows_the_secret_once_and_a_code_from_it_confirms(ge):
    # Arrange
    import base64
    import re
    import time

    from scitex_security.secret._grant_factor import totp

    shim = SimpleNamespace(env=ge.env(ge.keeper_home))
    rc, tty, _err = _run_on_pty(shim, "enroll-totp")
    b32 = re.search(rb"otpauth://totp/\S*secret=([A-Z2-7]+)", tty).group(1)
    before = ge.cli("enroll-totp", "--dry-run").stderr.decode()
    code = totp(base64.b32decode(b32), time.time())
    # Act
    confirmed = ge.cli("enroll-totp", "--confirm", code)
    after = ge.cli("enroll-totp", "--dry-run").stderr.decode()
    # Assert
    assert (
        rc,
        "authenticator: unconfirmed" in before,
        (confirmed.returncode, confirmed.stdout),
        "authenticator: enrolled" in after,
        b32 in confirmed.stderr + (ge.state / "audit.jsonl").read_bytes(),
    ) == (0, True, (0, b""), True, False)


def test_enroll_totp_is_refused_on_a_client(ge):
    # Arrange: a client names the keeper's socket and has no approval channel
    ge.write_config(channel="", socket=str(ge.root / "k.sock"))
    # Act
    r = ge.cli("enroll-totp", "--dry-run", env=ge.env(ge.agent_home))
    # Assert
    assert (r.returncode, "enrol on the keeper itself" in r.stderr.decode()) == (
        1,
        True,
    )


def test_enroll_totp_is_refused_with_a_relay(ge):
    # Arrange: a relay reaches a keeper elsewhere, even with a channel set
    env = dict(ge.env(ge.agent_home), SCITEX_SECURITY_GRANTS_RELAY="ssh keeper")
    # Act
    r = ge.cli("enroll-totp", "--dry-run", env=env)
    # Assert
    assert (r.returncode, "enrol on the keeper itself" in r.stderr.decode()) == (
        1,
        True,
    )


def test_enroll_totp_runs_on_a_keeper_whose_config_names_its_socket(ge):
    # Arrange: the keeper's own config names its socket and its channel
    ge.write_config(socket=str(ge.root / "k.sock"))
    # Act
    r = ge.cli("enroll-totp", "--dry-run")
    # Assert
    assert (r.returncode, "authenticator: absent" in r.stderr.decode()) == (0, True)


def test_by_default_a_request_needs_an_enrolled_authenticator(stored):
    # Arrange
    stored.write_config(factors=["code", "totp"])
    # Act
    r = stored.cli("request", "tmp-token", "--reason", REASON)
    # Assert
    assert (r.returncode, r.stdout, "'totp' is not ready" in r.stderr.decode()) == (
        1,
        b"",
        True,
    )


def test_the_enrolment_qr_code_is_drawn_without_any_system_package(capsys):
    # Arrange
    pytest.importorskip("segno")
    from scitex_security.secret._grant_keeper_cli import _show_qr

    uri = "otpauth://totp/Dummy:keeper?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    # Act
    _show_qr(uri)
    drawn = capsys.readouterr().out
    # Assert
    assert (len(drawn.splitlines()) > 10, "GEZDGNBV" in drawn) == (True, False)
