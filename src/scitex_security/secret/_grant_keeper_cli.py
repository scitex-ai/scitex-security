#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_keeper_cli.py

"""``scitex-security secret {enroll-totp,relay-grants,relay-review}``: keeper-side commands.

``enroll-totp`` puts the operator's authenticator app on the keeper;
``relay-grants`` is the forced command through which clients on other hosts
reach the keeper's socket; ``relay-review`` the one through which the
operator console on another host does. All run on the keeper host only.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time

import click
import scitex_logging as _slogging

from .._config import ConfigError
from ._common import SecretError, err, report, say
from ._grant_model import GrantSettings, GrantState

_STDOUT = _slogging.getPlainConsole(__name__)


def _fail(exc: Exception) -> None:
    if isinstance(exc, SecretError):
        report(exc)
        sys.exit(exc.code)
    err(f"scitex-security secret: ERROR: {exc}")
    sys.exit(1)


def _show_qr(uri: str) -> None:
    """Draw the URI as a QR code on the terminal.

    With the ``segno`` package (``scitex-security[keeper]``, pure Python) when
    it is installed, else with the ``qrencode`` program, which gets the URI
    on stdin, never on its command line. With neither, only the text line
    is shown.
    """
    try:
        import segno
    except ImportError:
        segno = None
    if segno is not None:
        segno.make(uri, error="m").terminal(out=sys.stdout, compact=True)
        return
    tool = shutil.which("qrencode")
    if tool is None:
        say("(no QR code: install scitex-security[keeper] or 'qrencode'; ")
        say(" the line below can be typed into the app instead)")
        return
    subprocess.run(
        [tool, "-t", "ANSIUTF8"], input=uri.encode(), stdout=sys.stdout, check=False
    )


@click.command("enroll-totp")
@click.option(
    "--issuer",
    default="scitex-security",
    show_default=True,
    help="Name the app shows for this entry.",
)
@click.option(
    "--account", default="keeper", show_default=True, help="Account label in the app."
)
@click.option("--replace", is_flag=True, help="Replace an existing enrolment.")
@click.option(
    "--confirm",
    "confirm_code",
    metavar="CODE",
    default=None,
    help="Activate the enrolment with one 6-digit code from the app.",
)
@click.option(
    "--unlock",
    is_flag=True,
    help="Lift the lock set after too many wrong codes in a day.",
)
@click.option("--dry-run", is_flag=True, help="Report the enrolment state only.")
def enroll_totp_cmd(issuer, account, replace, confirm_code, unlock, dry_run) -> None:
    """Enrol the operator's authenticator app on the keeper (run it there).

    Step 1 shows a QR code ONCE, on this terminal only; the secret behind
    it stays in the keeper's state directory. Step 2 activates it with one
    code from the app. Until then, requests that need the authenticator are
    refused. Refused when stdout is not a terminal, and on a client.

    \b
    Example:
      $ scitex-security secret enroll-totp
      $ scitex-security secret enroll-totp --confirm 123456
    """
    from ._grant_factor import TotpStore

    try:
        settings = GrantSettings.load()
        # A keeper's own config names its socket too (serve-grants' default,
        # keeper-local admin commands); what only a keeper has is an
        # approval channel. A relay, or a socket with no channel, is a client.
        if settings.relay or (settings.socket is not None and not settings.channel):
            raise SecretError(
                "enrol on the keeper itself, as the keeper's account "
                "(this process is configured as a client)"
            )
        store = TotpStore(settings.dir, settings.totp_max_age_s)
        state = GrantState(settings.dir)
        if dry_run:
            say(f"authenticator: {store.state()} ({store.path})")
            return
        with state.locked():
            now = time.time()
            if unlock:
                store.unlock()
                state.audit("totp-unlocked", now)
                say("authenticator unlocked")
                return
            if confirm_code is not None:
                store.confirm(confirm_code, now)
                state.audit("totp-confirmed", now)
                say("authenticator confirmed: approvals now need its code")
                return
            if not sys.stdout.isatty():
                raise SecretError(
                    "REFUSING to show the enrolment secret: stdout is not a terminal."
                )
            uri = store.enroll(issuer=issuer, account=account, replace=replace)
            state.audit("totp-enrolled", now, replaced=replace or None)
        _show_qr(uri)
        _STDOUT.emit(uri)
        say("scan it with the authenticator app, then run:")
        say("  scitex-security secret enroll-totp --confirm <6-digit code>")
        say("clear this terminal afterwards: what is shown above is the secret.")
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)


@click.command("relay-grants")
@click.option("--socket", "socket_path", default=None, help="The keeper's socket.")
@click.option(
    "--client",
    required=True,
    help="Who this SSH key is: written on every request, replacing what the "
    "remote side sent. Grants are bound to it.",
)
@click.option(
    "--agent",
    default=None,
    help="Also fix the agent label for this key (default: the caller's own).",
)
@click.option(
    "--reviewed-script", help="Absolute script path set by the administrator."
)
def relay_cmd(socket_path, client, agent, reviewed_script) -> None:
    """Carry one request from stdin to the keeper's socket (forced command).

    For a keeper on another host: each client key in the relay login's
    authorized_keys forces this command with its own --client NAME, e.g.

      restrict,from="203.0.113.7",command="... relay-grants --socket S --client host-a" ssh-ed25519 ...

    Only request, grant-status, read-granted, revoke of the client's own
    grants and the agent-blind uses (http.forward, ssh.certify) pass;
    storing and retiring secrets stay on the keeper host.

    \b
    Example:
      $ echo '{"v": 2, "op": "status", "agent": "a"}' | scitex-security secret relay-grants --socket PATH --client host-a
    """
    from ._grant_client import relay

    try:
        path = socket_path or GrantSettings.load().socket
        if path is None:
            raise SecretError("no socket: pass --socket PATH", code=2)
        relay(
            path,
            sys.stdin.buffer,
            sys.stdout.buffer,
            client=client,
            agent=agent,
            reviewed_script=reviewed_script,
        )
    except (SecretError, ConfigError, OSError) as exc:
        # The client reads stdout as protocol: refuse in the protocol too.
        message = exc.message if isinstance(exc, SecretError) else str(exc)
        notes = [
            n if isinstance(n, str) else n[1]
            for n in (exc.notes if isinstance(exc, SecretError) else ())
        ]
        sys.stdout.write(
            json.dumps({"ok": False, "error": message, "notes": notes}) + "\n"
        )
        sys.stdout.flush()
        sys.exit(1)


@click.command("relay-review")
@click.option("--socket", "socket_path", default=None, help="The keeper's socket.")
@click.option(
    "--pending-only",
    is_flag=True,
    help="Pass only the list of pending requests, and of it only the ids.",
)
def relay_review_cmd(socket_path, pending_only) -> None:
    """Carry one operator-console request to the keeper (forced command).

    For the console on another host (scitex.ai). The review login's key
    forces this command, e.g.

      restrict,from="203.0.113.9",command="... relay-review --socket S" ssh-ed25519 ...

    and the login is listed in secret_grants.review_users. Only listing
    pending requests, approving one with the operator's authenticator code
    and refusing one pass; the approval itself needs that code, so the key
    alone approves nothing. It can refuse, which needs no code.

    A program that only has to notice that a request waits (a notifier) gets
    its own key with --pending-only in the forced command: it receives the
    ids of the pending requests and can do nothing else.

    \b
    Example:
      $ echo '{"v": 2, "op": "review.pending", "agent": "operator-1"}' | scitex-security secret relay-review --socket PATH
    """
    from ._grant_client import relay_review

    try:
        path = socket_path or GrantSettings.load().socket
        if path is None:
            raise SecretError("no socket: pass --socket PATH", code=2)
        relay_review(path, sys.stdin.buffer, sys.stdout.buffer, pending_only)
    except (SecretError, ConfigError, OSError) as exc:
        message = exc.message if isinstance(exc, SecretError) else str(exc)
        sys.stdout.write(json.dumps({"ok": False, "error": message}) + "\n")
        sys.stdout.flush()
        sys.exit(1)


def register(group: click.Group) -> None:
    group.add_command(enroll_totp_cmd)
    group.add_command(relay_cmd)
    group.add_command(relay_review_cmd)


__all__ = ["register"]

# EOF
