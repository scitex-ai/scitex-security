#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_exec.py

"""``scitex-security secret exec NAME [--env VAR ...] -- CMD ARGS...``.

THE way an agent uses a borrowed secret: no home-made script, no pipe, no
copy on disk. In one command it

1. reuses the caller's live grant for NAME (approved: at once; pending:
   waits for it), or asks for one (``--reason`` is then required) and
   waits, printing every refused answer as soon as the keeper reads it;
2. reads the value and runs CMD with it in the environment variable(s)
   (``github-*`` names: ``GH_TOKEN`` and ``GITHUB_TOKEN``; otherwise
   ``--env`` is required);
3. exits with CMD's exit status. Any keeper or grant failure exits
   non-zero with the reason, before CMD runs. The value is never printed.

CMD is resolved to an absolute path first. When it is a script (a ``#!``
text file -- a wrapper or shim), a loud warning names it: a wrapper may
replace the variable (``gh`` shims that set their own ``GH_TOKEN`` burnt
an approved grant on 2026-12-22). ``--real-binary PATH`` runs PATH instead.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence

import click

from .._config import ConfigError
from ._common import SecretError, say, warn
from ._grant_wait import INTERVAL_OPTION, TIMEOUT_OPTION, finish, run_wait

#: Variables filled by default, by secret name pattern.
DEFAULT_ENV = (("github-", ("GH_TOKEN", "GITHUB_TOKEN")),)


def env_names(stem: str, given: Sequence[str]) -> List[str]:
    if given:
        names = list(given)
    else:
        names = next((list(v) for p, v in DEFAULT_ENV if stem.startswith(p)), [])
    if not names:
        raise SecretError(
            f"say where the value of '{stem}' goes: --env VAR (repeatable)",
            ["  e.g.  scitex-security secret exec NAME --env API_TOKEN -- CMD ..."],
            code=2,
        )
    for n in names:
        if not n.replace("_", "").isalnum() or n[0].isdigit():
            raise SecretError(f"bad environment variable name {n!r}", code=2)
    return names


def resolve(command: str, real_binary: Optional[str]) -> "tuple[str, str]":
    """(absolute path to run, warning or '')."""
    if real_binary:
        path = Path(real_binary)
        if not path.is_absolute() or not os.access(path, os.X_OK) or path.is_dir():
            raise SecretError(
                f"--real-binary {real_binary}: not an absolute executable path",
                code=2,
            )
        found = str(path)
    else:
        found = shutil.which(command) or ""
        if not found:
            raise SecretError(f"command not found: {command}", code=127)
        found = os.path.abspath(found)
    try:
        with open(found, "rb") as fh:
            head = fh.read(256)
    except OSError:
        head = b""
    if not head.startswith(b"#!"):
        return found, ""
    shebang = head[2:].split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    return found, (
        f"WARNING: {command} resolves to {found}, a SCRIPT (#!{shebang}), not the "
        "real program: a wrapper or shim may replace or drop the variable. "
        "If the grant must reach the real tool, pass --real-binary PATH "
        "(e.g. --real-binary /usr/bin/gh or /usr/local/bin/gh)."
    )


def _mine(grants: list, stem: str) -> "tuple[Optional[dict], Optional[dict]]":
    """(approved, pending) grant of this caller for ``stem``."""
    hits = [g for g in grants if g["name"] in (stem, stem + ".gpg")]
    approved = next((g for g in hits if g["state"] == "approved"), None)
    pending = next((g for g in hits if g["state"] == "pending"), None)
    return approved, pending


def _last(grants: list, stem: str) -> Optional[dict]:
    hits = [g for g in grants if g["name"] in (stem, stem + ".gpg")]
    return max(hits, key=lambda g: g["requested_at"] or "") if hits else None


def obtain(op, stem, reason, ttl, interval, timeout, dry_run) -> Optional[dict]:
    """An approved grant (asked for or waited on when needed); None on dry-run.
    Exits with ``grant-wait``'s status when the grant ends unapproved."""
    status = op("status", all=True, everyone=False)
    for line in status.get("warnings") or ():
        warn(line)
    grants = status.get("grants") or []
    approved, pending = _mine(grants, stem)
    if approved is not None:
        say(
            f"using grant {approved['id']} for {stem} "
            f"({approved['seconds_left']}s left, no new approval needed)"
        )
        return None if dry_run else approved
    if pending is not None:
        target = pending["id"]
        say(f"grant {target} for {stem} is pending: waiting for the operator")
    else:
        if not reason:
            notes = ["  the operator reads the reason next to the question"]
            last = _last(grants, stem)
            if last is not None:
                notes.insert(
                    0,
                    f"  your last grant {last['id']} is {last['state']}"
                    f": {last['close_reason'] or '-'}"
                    + (
                        f" (refused answer: {last['last_refusal']})"
                        if last.get("last_refusal")
                        else ""
                    ),
                )
            raise SecretError(
                f"no live grant for '{stem}': add --reason TEXT to ask for one",
                notes,
                code=2,
            )
        if dry_run:
            say(f"would ask the operator for {stem} ({ttl or 'default ttl'})")
            return None
        grant = op("request", name=stem, reason=reason, ttl=ttl)["grant"]
        target = grant["id"]
        say(f"asked the operator: grant {target} for {stem} ({grant['ttl']})")
    if dry_run:
        return None
    final = run_wait(op, target, interval, timeout)
    if final["state"] != "approved":
        sys.exit(finish(final))
    say(f"grant {target} approved: {final['seconds_left']}s left")
    return final


def run_with(op, stem: str, names: List[str], argv: List[str]) -> int:
    """Read the value and run ``argv`` with it in ``names``; CMD's status."""
    result = op("read", name=stem)
    for line in result.get("warnings") or ():
        warn(line)
    raw = base64.b64decode(result["secret_b64"])
    value = raw.decode("utf-8", "strict").rstrip("\r\n")
    del raw
    if not value or "\x00" in value:
        raise SecretError(
            f"'{stem}' is not a one-line text value: it cannot go in an "
            "environment variable"
        )
    env = dict(os.environ)
    env.update({n: value for n in names})
    del value
    say(f"running {argv[0]} with {', '.join(names)} set from {stem}")
    try:
        proc = subprocess.run(argv, env=env, check=False)
    except OSError as exc:
        raise SecretError(f"could not run {argv[0]}: {exc.strerror}", code=126)
    finally:
        env.clear()
    code = proc.returncode
    return 128 - code if code < 0 else code


@click.command(
    "exec",
    # Options of exec go before ``--``; everything after it is CMD's.
    context_settings={"ignore_unknown_options": True},
)
@click.argument("name")
@click.argument("command", nargs=-1, required=True, type=click.UNPROCESSED)
@click.option(
    "--env",
    "env_vars",
    multiple=True,
    metavar="VAR",
    help="Put the value in VAR (repeatable). Default for github-*: "
    "GH_TOKEN and GITHUB_TOKEN.",
)
@click.option("--ttl", default=None, metavar="2h", help="When asking: how long.")
@click.option(
    "--reason",
    default=None,
    help="When asking: why (shown to the operator). Required then.",
)
@click.option(
    "--real-binary",
    default=None,
    metavar="PATH",
    help="Run this absolute path instead of what CMD resolves to.",
)
@click.option("--agent", default=None, help="Who is asking (as for request).")
@click.option(
    "--dry-run",
    is_flag=True,
    help="Say what would happen; ask nothing, read nothing, run nothing.",
)
@INTERVAL_OPTION
@TIMEOUT_OPTION
def exec_cmd(
    name, command, env_vars, ttl, reason, real_binary, agent, dry_run, interval, timeout
) -> None:
    """Run CMD with a borrowed secret in its environment (asks and waits if needed).

    Reuses your live grant for NAME, or asks the operator (needs --reason)
    and waits; then runs CMD with the value in --env VAR(s) and exits with
    CMD's status. The value is never printed. Refusals print as they happen.

    \b
    Example:
      $ scitex-security secret exec github-admin-20261222-to-20271222 \\
          --reason "create the scitex-ai/demo repository" -- gh repo create scitex-ai/demo --private
      $ scitex-security secret exec cf-dns --env CF_API_TOKEN --dry-run -- ./update-dns.sh
    """
    from ._grant_cli import _fail, keeper

    stem = name[:-4] if name.endswith(".gpg") else name
    try:
        names = env_names(stem, env_vars)
        program, warning = resolve(command[0], real_binary)
        if warning:
            warn(warning)
        op = keeper(agent)
        grant = obtain(op, stem, reason, ttl, interval, timeout, dry_run)
        if dry_run:
            say(f"dry run: would run {program} with {', '.join(names)} set from {stem}")
            return
        assert grant is not None
        code = run_with(op, stem, names, [program, *command[1:]])
    except (SecretError, ConfigError, OSError, UnicodeDecodeError) as exc:
        if isinstance(exc, UnicodeDecodeError):
            exc = SecretError(f"'{stem}' is not UTF-8 text: it cannot go in a variable")
        _fail(exc)
    sys.exit(code)


__all__ = ["env_names", "exec_cmd", "resolve", "run_with"]

# EOF
