#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_cli.py

"""``scitex-security secret {request,grant-status,read-granted,revoke,retire,serve-grants}``.

Just-in-time grants for restricted secrets. Same contract as the rest of
``secret``: stdout is the payload only (a grant id, a table, or the secret,
byte-exact), diagnostics are on stderr, a failure exits non-zero and never
prints a plausible value.

Each command goes to the keeper's socket when one is configured
(``$SCITEX_SECURITY_GRANTS_SOCKET`` / ``secret_grants.socket``); otherwise
this process is its own keeper.
"""

from __future__ import annotations

import base64
import json
import signal
import sys
import tempfile
import threading
from pathlib import Path
from typing import Callable, Optional

import click
import scitex_logging as _slogging

from .._config import ConfigError
from ._common import SecretError, err, report, say, warn
from ._grant_model import Caller, GrantSettings

_STDOUT = _slogging.getPlainConsole(__name__)
_AGENT_HELP = (
    "Who is asking (default: $SCITEX_SECURITY_AGENT_ID, then $SCITEX_CARDS_AGENT_ID)."
)


def _fail(exc: Exception) -> None:
    if isinstance(exc, SecretError):
        report(exc)
        sys.exit(exc.code)
    err(f"scitex-security secret: ERROR: {exc}")
    sys.exit(1)


def keeper(agent: Optional[str] = None) -> Callable[..., dict]:
    """``op(name, **fields) -> result`` against the configured keeper."""
    settings = GrantSettings.load()
    caller = Caller.from_process(agent)
    if settings.socket is not None:
        from ._grant_client import call

        return lambda op, **fields: call(
            settings.socket, dict(fields, op=op, agent=caller.agent)
        )
    if settings.relay:
        from ._grant_client import call_relay
        from ._relay_backoff import STATE_FILENAME

        # Beside the grant state of this user (0700), shared by its agents.
        backoff_file = settings.dir.parent / STATE_FILENAME
        return lambda op, **fields: call_relay(
            settings.relay,
            dict(fields, op=op, agent=caller.agent),
            backoff_file=backoff_file,
        )

    def local(op: str, **fields) -> dict:
        from ._grant_broker import dispatch
        from ._grant_channel import channel_for
        from ._grant_engine import GrantEngine

        channel = channel_for(settings) if settings.channel else None
        # Its own keeper is also its own administrator.
        return dispatch(GrantEngine(settings, channel), op, fields, caller, admin=True)

    return local


def _warnings(result: dict) -> None:
    for line in result.get("warnings") or ():
        warn(line)


def store_restricted(
    target: str,
    source_file: Optional[str],
    *,
    allow_loose_perms: bool = False,
    replace: bool = False,
    agent: Optional[str] = None,
    policy_file: Optional[str] = None,
) -> str:
    """Encrypt to the keeper's key only and hand the ciphertext to the keeper.

    The plaintext is encrypted here, in a private temp dir, to the keys in
    the restricted recipient directory; only the ciphertext travels.
    ``policy_file`` (YAML or JSON) declares the secret's use policy
    (``_use_policy``); the keeper checks it again and keeps it.
    """
    from ._encrypt import encrypt
    from ._use_policy import parse_policy

    policy = None
    if policy_file:
        import yaml

        try:
            policy = yaml.safe_load(Path(policy_file).read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise SecretError(f"--policy: not YAML/JSON ({type(exc).__name__})")
        parse_policy(policy)  # fail here, before anything is encrypted

    settings = GrantSettings.load()
    if settings.recipient_fingerprints:
        from ._gpg import recipients

        found = {
            r.fingerprint.upper() for r in recipients(directory=settings.recipients)
        }
        if found != set(settings.recipient_fingerprints):
            raise SecretError(
                f"the keys in {settings.recipients} are not the pinned ones "
                "(secret_grants.recipient_fingerprints); refusing to encrypt"
            )
    op = keeper(agent)
    with tempfile.TemporaryDirectory(prefix="scitex-restricted.") as tmp:
        result = encrypt(
            target,
            source_file,
            allow_loose_perms=allow_loose_perms,
            store=Path(tmp),
            recipient_dir=settings.recipients,
        )
        blob = result.path.read_bytes()
    stored = op(
        "put",
        name=target,
        ciphertext_b64=base64.b64encode(blob).decode("ascii"),
        replace=replace,
        policy=policy,
    )
    if stored.get("ca_public_key"):
        say("CA public key (put it in each target's TrustedUserCAKeys):")
        _STDOUT.emit(stored["ca_public_key"])
    if stored.get("use"):
        how = (
            "never released, only used through the keeper"
            if stored.get("release") == "never"
            else "used through the keeper, or released through a grant"
        )
        return f"stored restricted secret {stored['name']} ({how}): {stored['use']}"
    return (
        f"stored restricted secret {stored['name']} "
        f"({result.n_recipients} keeper key(s), opened by the keeper; "
        "released only through an approved grant)"
    )


# ------------------------------------------------------------------- request
@click.command("request")
@click.argument("name")
@click.option(
    "--reason", required=True, help="Why it is needed; shown to the operator."
)
@click.option("--ttl", default=None, metavar="30m", help="How long: 90s, 30m, 2h.")
@click.option("--agent", default=None, help=_AGENT_HELP)
@click.option("--json", "as_json", is_flag=True, help="Emit the grant as JSON.")
def request_cmd(name, reason, ttl, agent, as_json) -> None:
    """Ask the operator for a restricted secret, for a short time.

    Opens a pending grant and sends the operator one question with a
    one-time code. stdout carries the grant id; the secret becomes readable
    only after the operator's verified answer "OK <code>".

    \b
    Example:
      $ scitex-security secret request dns-admin --reason "rotate the MX record" --ttl 30m
      $ scitex-security secret grant-status
    """
    try:
        result = keeper(agent)("request", name=name, reason=reason, ttl=ttl)
        where = GrantSettings.load()
        if where.socket is None and not where.relay:
            warn(
                "no keeper socket is configured: this process is its own keeper. "
                "The grant is recorded and expires, but nothing stops this "
                "account from decrypting."
            )
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    grant = result["grant"]
    if as_json:
        _STDOUT.emit(json.dumps(grant, indent=2))
        return
    say(
        f"asked the operator: grant {grant['id']} for {grant['name']} "
        f"({grant['ttl']}) is pending; it lapses unanswered in "
        f"{grant['seconds_left']}s"
    )
    say("  check:  scitex-security secret grant-status")
    _STDOUT.emit(grant["id"])


@click.command("list-capabilities")
@click.option("--json", "as_json", is_flag=True, help="Emit capabilities as JSON.")
def list_capabilities_cmd(as_json: bool) -> None:
    """List the Keeper's published use-only capabilities for this host.

    \b
    Example:
      $ scitex-security secret list-capabilities --json
    """
    try:
        capabilities = keeper()("capabilities")["capabilities"]
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if as_json:
        _STDOUT.emit(json.dumps(capabilities, indent=2))
        return
    for capability in capabilities:
        _STDOUT.emit(f"{capability['name']}\t{capability['description']}")


# -------------------------------------------------------------- grant-status
@click.command("grant-status")
@click.option("--all", "show_all", is_flag=True, help="Include closed grants.")
@click.option("--everyone", is_flag=True, help="Every caller's grants, not only mine.")
@click.option("--agent", default=None, help=_AGENT_HELP)
@click.option("--json", "as_json", is_flag=True, help="Emit the grants as JSON.")
def status_cmd(show_all, everyone, agent, as_json) -> None:
    """Show grants and what is left of them (never a code or a secret).

    Reads the operator's answers first, so a pending grant turns approved
    or denied here.

    \b
    Example:
      $ scitex-security secret grant-status
      $ scitex-security secret grant-status --all --everyone --json
    """
    try:
        result = keeper(agent)("status", all=show_all, everyone=everyone)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    _warnings(result)
    grants = result["grants"]
    if as_json:
        _STDOUT.emit(json.dumps(grants, indent=2))
        return
    if not grants:
        say("no grants" if show_all else "no live grants (--all shows closed ones)")
        return
    for g in grants:
        left = "-" if g["seconds_left"] is None else f"{g['seconds_left']}s"
        note = f"  ({g['close_reason']})" if g["close_reason"] else ""
        _STDOUT.emit(
            f"{g['id']}  {g['state']:<8}  {g['name']:<24}  {g['agent']:<20}  "
            f"left {left:<7}{note}"
        )


# -------------------------------------------------------------- grant-history
@click.command("grant-history")
@click.option("--limit", type=click.IntRange(1, 100), default=50, show_default=True)
def history_cmd(limit: int) -> None:
    """Export recent verified audit events as JSON on the keeper host.

    \b
    Example:
      $ scitex-security secret grant-history --limit 20
    """
    try:
        result = keeper()("history", limit=limit)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    _STDOUT.emit(json.dumps({"total": result["total"], "events": result["events"]}))


# -------------------------------------------------------------- read-granted
@click.command("read-granted")
@click.argument("name")
@click.option("--agent", default=None, help=_AGENT_HELP)
@click.option(
    "--force-tty",
    is_flag=True,
    help="Allow printing the secret to a terminal (refused by default).",
)
def read_cmd(name, agent, force_tty) -> None:
    """Print a restricted secret, byte-exact, while your grant is approved.

    Works only for the caller that asked, between the operator's approval
    and the end of the granted time. There is no file output: a copy on
    disk would outlive the grant. Pipe it into the one command that needs it.

    \b
    Example:
      $ scitex-security secret read-granted dns-admin | consumer --token-stdin
    """
    try:
        if sys.stdout.isatty() and not force_tty:
            raise SecretError(
                f"REFUSING to print the secret for {name} to a terminal.",
                [
                    f"  pipe it:  scitex-security secret read-granted {name} | cmd",
                    "  on screen anyway:  --force-tty",
                ],
            )
        result = keeper(agent)("read", name=name)
        _warnings(result)
        data = base64.b64decode(result["secret_b64"])
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


# -------------------------------------------------------------------- revoke
@click.command("revoke")
@click.argument("target", required=False)
@click.option(
    "--all",
    "everything",
    is_flag=True,
    help="Close every live grant of every caller (needs --yes).",
)
@click.option("--dry-run", is_flag=True, help="List what would be closed.")
@click.option("-y", "--yes", is_flag=True, help="Confirm --all.")
@click.option("--agent", default=None, help=_AGENT_HELP)
def revoke_cmd(target, everything, dry_run, yes, agent) -> None:
    """Close live grants now: by grant id, by secret name, or --all.

    Anyone who can reach the keeper may revoke. The secret itself is not
    changed; rotate it at its provider if it may have leaked. stdout
    carries the number of grants closed (or, with --dry-run, that would be).

    \b
    Example:
      $ scitex-security secret revoke dns-admin
      $ scitex-security secret revoke --all --dry-run
      $ scitex-security secret revoke --all --yes
    """
    try:
        if everything and not (yes or dry_run):
            raise SecretError(
                "--all closes every caller's grants: add --yes (or --dry-run to look)",
                code=2,
            )
        result = keeper(agent)("revoke", target=target, all=everything, dry_run=dry_run)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    verb = "would revoke" if dry_run else "revoked"
    for g in result["grants"]:
        say(f"{verb} {g['id']} ({g['name']}, {g['agent']})")
    if not result["grants"]:
        say("nothing to revoke")
    _STDOUT.emit(str(len(result["grants"])))


# -------------------------------------------------------------------- retire
@click.command("retire")
@click.argument("name")
@click.option("--agent", default=None, help=_AGENT_HELP)
def retire_cmd(name, agent) -> None:
    """Take a restricted secret out of use: close its grants, set it aside.

    The ciphertext is moved into the store's .retired/ directory (not
    deleted). Revoke the credential at its provider first.

    \b
    Example:
      $ scitex-security secret retire dns-admin
    """
    try:
        result = keeper(agent)("retire", name=name)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    say(f"retired {result['name']} ({len(result['revoked'])} grant(s) revoked)")


# -------------------------------------------------------------- serve-grants
@click.command("serve-grants")
@click.option("--socket", "socket_path", default=None, help="Unix socket to listen on.")
@click.option(
    "--socket-mode", default="660", show_default=True, help="Octal socket mode."
)
@click.option(
    "--allow-uid",
    "allow_uids",
    type=int,
    multiple=True,
    help="Only these Unix users may call (repeatable; default: whoever the "
    "socket's permissions let in).",
)
@click.option(
    "--relay-user",
    "relay_users",
    multiple=True,
    help="Account whose requests come through relay-grants (repeatable; "
    "also secret_grants.relay_users).",
)
@click.option(
    "--admin-user",
    "admin_users",
    multiple=True,
    help="Account that may store, retire and revoke everything, besides the "
    "keeper's own and root (repeatable; also secret_grants.admin_users).",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Check the settings and the approval channel (a mail channel logs "
    "in to its servers), then exit.",
)
def serve_cmd(
    socket_path, socket_mode, allow_uids, relay_users, admin_users, dry_run
) -> None:
    """Run the grant keeper on a Unix socket (run it as a dedicated account).

    The keeper holds the restricted key in its own GNUPGHOME, asks the
    operator through the configured approval channel, and releases a secret
    only to the caller whose grant was approved.

    \b
    Example:
      $ scitex-security secret serve-grants --socket /run/scitex-grants/keeper.sock
    """
    from ._grant_broker import serve, uids
    from ._grant_channel import channel_for
    from ._grant_engine import GrantEngine

    try:
        settings = GrantSettings.load()
        path = socket_path or settings.socket
        if path is None:
            raise SecretError(
                "no socket: pass --socket PATH or set secret_grants.socket", code=2
            )
        channel = channel_for(settings)
        engine = GrantEngine(settings, channel)
        relay_uids = uids(tuple(relay_users) + settings.relay_users)
        admin_uids = uids(tuple(admin_users) + settings.admin_users)
        review_uids = uids(settings.review_users)
        if dry_run:
            check = getattr(channel, "check", None)
            if check is not None:
                check()
            say(
                f"ok: socket {path}, state {settings.dir}, store {settings.store}, "
                f"channel {settings.channel}, {len(settings.allow)} allow pattern(s)"
            )
            return
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        serve(
            engine,
            path,
            mode=int(socket_mode, 8),
            allowed_uids=set(allow_uids) or None,
            relay_uids=relay_uids,
            admin_uids=admin_uids,
            review_uids=review_uids,
            stop=stop,
        )
    except (SecretError, ConfigError, OSError, ValueError) as exc:
        _fail(exc)


def register(group: click.Group) -> None:
    for command in (
        request_cmd,
        list_capabilities_cmd,
        status_cmd,
        history_cmd,
        read_cmd,
        revoke_cmd,
        retire_cmd,
        serve_cmd,
    ):
        group.add_command(command)
    from ._grant_keeper_cli import register as register_keeper
    from ._use_cli import register as register_use

    register_keeper(group)
    register_use(group)


__all__ = ["keeper", "register", "store_restricted"]

# EOF
