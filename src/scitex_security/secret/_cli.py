#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_cli.py

"""``scitex-security secret {encrypt,decrypt,list,list-recipients}``.

The just-in-time grant commands (``request``, ``grant-status``,
``read-granted``, ``revoke``, ``retire``, ``serve-grants``) live in
``_grant_cli`` and are registered on the same group.

Thin wrappers over :mod:`scitex_security.secret`. The contract is the one
the shell tools established: stdout is the payload only (the secret,
byte-exact, or a path), every diagnostic is on stderr, a failure exits 1
and a usage error exits 2.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import click
import scitex_logging as _slogging

from .._config import ConfigError
from ._common import SecretError, copy_stream, err, report, say

_STDOUT = _slogging.getPlainConsole(__name__)


def _fail(exc: Exception) -> None:
    if isinstance(exc, SecretError):
        report(exc)
        sys.exit(exc.code)
    err(f"scitex-security secret: ERROR: {exc}")
    sys.exit(1)


def _usage_error(ctx: click.Context, message: str) -> None:
    err(message)
    say(ctx.get_usage())
    say(f"Try '{ctx.command_path} -h' for help.")
    sys.exit(2)


@click.group("secret")
def secret_group() -> None:
    """GPG password store: encrypt to every host, decrypt byte-exact.

    \b
    stdout = the payload only (the secret, or the -o path); every
    diagnostic goes to stderr; failures exit non-zero.
    Env: PW_DIR (store, exclusive), PW_REPO (recipient keys), PW_GPG, GNUPGHOME,
         SCITEX_SECURITY_SECRET_FALLBACK_STORES / _REPOS (os.pathsep-separated).
    Restricted secrets (encrypt --restricted) are released only through a
    grant: request -> operator's OK -> read-granted, until it expires.
    With --policy the keeper uses them instead (secret exec-http, secret login-ssh):
    the agent never receives the value.
    """


# ------------------------------------------------------------------- encrypt
@secret_group.command("encrypt", context_settings={"allow_extra_args": True})
@click.option("-t", "target", metavar="NAME.gpg", help="Bare target name ending .gpg.")
@click.option(
    "-f",
    "source_file",
    metavar="FILE",
    help="Read the secret from FILE (must be chmod 600). Default: stdin, "
    "or a hidden prompt when stdin is a terminal.",
)
@click.option(
    "--allow-loose-perms",
    is_flag=True,
    help="Accept a -f FILE that group/others can read (warns).",
)
@click.option(
    "--restricted",
    is_flag=True,
    help="Encrypt to the grant keeper's key only (no host key): readable "
    "solely through an approved grant (secret request / read-granted).",
)
@click.option(
    "--replace",
    is_flag=True,
    help="With --restricted: replace an existing restricted secret.",
)
@click.option(
    "--policy",
    "policy_file",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="With --restricted: YAML/JSON use policy (release: never, http: ..., "
    "ssh_cert: ...). Shown to the operator in every approval question.",
)
@click.option(
    "-p",
    "--password",
    "password",
    is_flag=False,
    flag_value="",
    default=None,
    hidden=True,
    expose_value=True,
)
@click.pass_context
def encrypt_cmd(
    ctx,
    target,
    source_file,
    allow_loose_perms,
    restricted,
    replace,
    policy_file,
    password,
) -> None:
    """Store a secret as NAME.gpg, encrypted to every recipient host.

    There is NO -p: a secret on the command line is visible in ps and shell
    history. Pipe it, use -f FILE, or run with no input for a hidden prompt.
    The previous ciphertext is kept until the new one verifies.

    \b
    Example:
      $ printf '%s' "$X" | scitex-security secret encrypt -t service.gpg
      $ scitex-security secret encrypt -t service.gpg -f ~/.private/value
      $ printf '%s' "$X" | scitex-security secret encrypt --restricted -t admin.gpg
      $ scitex-security secret encrypt --restricted -t cf-dns.gpg -f token --policy cf-dns.yaml
    """
    from ._encrypt import encrypt

    if password is not None:
        err(
            "scitex-security secret encrypt: ERROR: there is no -p: a secret on the "
            "command line is visible in ps and shell history."
        )
        err(
            "  Pipe it (printf '%s' \"$X\" | scitex-security secret encrypt -t NAME.gpg), "
            "use -f FILE, or run with no input for a hidden prompt."
        )
        sys.exit(2)
    if ctx.args:
        err(
            f"unexpected argument: {ctx.args[0]} (the target goes after -t; "
            "the secret on stdin or -f FILE)"
        )
        sys.exit(2)
    if not target:
        _usage_error(ctx, "No target given.")
    if replace and not restricted:
        _usage_error(ctx, "--replace only applies with --restricted.")
    if policy_file and not restricted:
        _usage_error(ctx, "--policy only applies with --restricted.")
    try:
        if restricted:
            from ._grant_cli import store_restricted

            say(
                store_restricted(
                    target,
                    source_file,
                    allow_loose_perms=allow_loose_perms,
                    replace=replace,
                    policy_file=policy_file,
                )
            )
            return
        result = encrypt(target, source_file, allow_loose_perms=allow_loose_perms)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    say(result.describe())


# ------------------------------------------------------------------- decrypt
@secret_group.command("decrypt", context_settings={"allow_extra_args": True})
@click.option("-t", "target", metavar="TARGET", help="Store name, e.g. service.gpg.")
@click.option(
    "-y",
    "yes",
    is_flag=True,
    help="Accept a fuzzy match, only when exactly one target contains TARGET.",
)
@click.option(
    "-a",
    "include_noise",
    is_flag=True,
    help="Let suggestions include bash-config-*/bash-archive-*.",
)
@click.option(
    "-o",
    "out",
    metavar="FILE",
    help="Write the secret to a fresh 0600 FILE (never overwrites; private dir "
    "only); stdout then carries only the path.",
)
@click.option(
    "--force-tty",
    is_flag=True,
    help="Allow printing the secret to a terminal (refused by default).",
)
@click.pass_context
def decrypt_cmd(ctx, target, yes, include_noise, out, force_tty) -> None:
    """Print a stored secret, byte-exact, to stdout (or -o FILE).

    TARGET may also be given positionally. The extension may be omitted when
    only one of NAME.gpg / NAME.ssl exists. On a miss the closest targets are
    printed as "did you mean: ..." and nothing reaches stdout.

    \b
    Example:
      $ PW="$(scitex-security secret decrypt -t service.gpg)"
      $ scitex-security secret decrypt -t service -o ~/.private/service.secret
    """
    from ._decrypt import (
        _publish,
        check_output_path,
        resolve,
        shred_hint,
        staged_plaintext,
        tty_refusal,
    )

    extra = list(ctx.args)
    if not target and len(extra) == 1:
        target = extra.pop()
    if extra:
        _usage_error(ctx, f"unexpected argument: {extra[0]}")
    if not target:
        _usage_error(ctx, "No target given.")
    try:
        store, name = resolve(target, yes=yes, include_noise=include_noise)
        if out is not None:
            check_output_path(out)
        elif sys.stdout.isatty() and not force_tty:
            # A secret on a screen ends up in scrollback, screenshots,
            # screencasts and shoulder-surfing.
            raise tty_refusal(name)
        with staged_plaintext(store, name) as tmp:
            if out is not None:
                _publish(tmp, Path(out))
                _STDOUT.emit(out)
                # A plaintext file outlives this command: remind the reader.
                say(shred_hint(out))
            else:
                copy_stream(tmp, sys.stdout.buffer)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)


# ---------------------------------------------------------------------- list
def _columns(names, width: int) -> list:
    colw = max(len(n) for n in names) + 2
    ncols = max(1, (width - 2) // colw)
    nrows = -(-len(names) // ncols)
    rows = []
    for r in range(nrows):
        cells = [
            names[c * nrows + r] for c in range(ncols) if c * nrows + r < len(names)
        ]
        rows.append("".join(c.ljust(colw) for c in cells).rstrip())
    return rows


@secret_group.command("list")
@click.argument("pattern", required=False, default="")
@click.option(
    "-a", "include_noise", is_flag=True, help="Include bash-config-*/bash-archive-*."
)
@click.option("--json", "as_json", is_flag=True, help="Emit names as JSON on stdout.")
def list_cmd(pattern: str, include_noise: bool, as_json: bool) -> None:
    """List store targets (to stderr), filtered by a case-insensitive PATTERN.

    \b
    Example:
      $ scitex-security secret list scitex
      $ scitex-security secret list -a
    """
    from ._store import list_targets

    try:
        listings = list_targets(pattern, include_noise)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if as_json:
        _STDOUT.emit(
            json.dumps(
                [
                    {
                        "store": str(x.store),
                        "targets": x.shown,
                        "total": x.total,
                        "hidden_noise": 0 if include_noise else x.hidden_noise,
                        "suggestions": x.suggestions,
                    }
                    for x in listings
                ],
                indent=2,
            )
        )
        return
    tty = sys.stderr.isatty()
    width = int(
        os.environ.get("COLUMNS") or shutil.get_terminal_size((100, 24)).columns
    )
    for x in listings:
        say(x.summary(include_noise))
        if x.shown:
            lines = _columns(x.shown, width) if tty else x.shown
            for line in lines:
                say(f"  {line}")
        for name in x.suggestions:
            say(f"  did you mean: {name}")


# ---------------------------------------------------------------- recipients
@secret_group.command("list-recipients")
@click.option(
    "--json", "as_json", is_flag=True, help="Emit the recipient list as JSON."
)
def recipients_cmd(as_json: bool) -> None:
    """List the recipient host keys new secrets are encrypted to (stdout).

    \b
    Example:
      $ scitex-security secret list-recipients
    """
    from ._gpg import recipients

    try:
        recips = recipients(quiet=True)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if as_json:
        _STDOUT.emit(
            json.dumps(
                [{"host": r.host, "fingerprint": r.fingerprint} for r in recips],
                indent=2,
            )
        )
        return
    for r in recips:
        _STDOUT.emit(f"{r.host:<22} {r.fingerprint}")


# The name first requested for this verb; kept as a hidden alias so either
# spelling works (the visible, audited name is the verb-noun list-recipients).
secret_group.add_command(
    click.Command(
        "recipients",
        callback=recipients_cmd.callback,
        params=list(recipients_cmd.params),
        help=recipients_cmd.help,
        hidden=True,
    )
)


from ._grant_cli import register as _register_grants  # noqa: E402

_register_grants(secret_group)

__all__ = ["secret_group"]

# EOF
