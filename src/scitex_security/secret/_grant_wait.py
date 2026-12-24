#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_wait.py

"""``scitex-security secret grant-wait`` and ``request --wait``.

Block until a grant leaves ``pending`` -- approved, denied, expired,
revoked or failed -- by asking the keeper for its status every few
seconds, so that an approved grant is picked up at once instead of at the
caller's next check (the grant's time starts at approval).

Exit status says how it ended, so a script can branch on it without
parsing text:

====  ==========================================================
0     approved: ``read-granted`` (or ``use``) works now
3     denied by the operator (or too many wrong codes)
4     expired (not answered in time, or the granted time is over)
5     revoked, or the operator could not be asked
6     still pending when ``--timeout`` ran out (nothing is closed)
1     an error: no such grant, or the keeper stayed unreachable
====  ==========================================================

Each check is one ordinary ``status`` call (one SSH connection through a
relay). The keeper reads the operator's mail at most once per its own
``poll_interval`` however often it is asked, so a short interval costs the
keeper nothing extra.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Callable, Optional

import click
import scitex_logging as _slogging

from .._config import ConfigError
from ._common import SecretError, say, warn
from ._grant_model import parse_ttl

_STDOUT = _slogging.getPlainConsole(__name__)

EXIT_BY_STATE = {
    "approved": 0,
    "denied": 3,
    "expired": 4,
    "revoked": 5,
    "failed": 5,
}
EXIT_TIMEOUT = 6
#: Seconds between two checks, unless ``--interval`` says otherwise.
DEFAULT_INTERVAL_S = 5
MIN_INTERVAL_S, MAX_INTERVAL_S = 2, 300
#: How long the keeper may stay unreachable before waiting gives up. Covers
#: the relay client's own back-off (``_relay_backoff``) after a short outage.
ERROR_PATIENCE_S = 20 * 60


def _find(grants: list, target: str) -> Optional[dict]:
    """The grant with id ``target``, or the newest one for secret ``target``."""
    if target.startswith("g-"):
        return next((g for g in grants if g["id"] == target), None)
    stem = target[:-4] if target.endswith(".gpg") else target
    mine = [g for g in grants if g["name"] in (stem, stem + ".gpg")]
    return max(mine, key=lambda g: g["requested_at"] or "") if mine else None


def _tell(grant: dict, told: int) -> int:
    """Print (stderr) what happened to the grant since the last look: a
    refused answer shows the moment the keeper has read it."""
    notes = grant.get("notes") or []
    for n in notes[told:]:
        line = f"grant {grant['id']}: {n['event']}" + (
            f": {n['reason']}" if n.get("reason") else ""
        )
        (warn if n["event"] in ("refused", "notice-failed") else say)(line)
    return len(notes)


def wait_for_grant(
    op: Callable[..., dict],
    target: str,
    *,
    interval_s: float = DEFAULT_INTERVAL_S,
    timeout_s: Optional[float] = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Ask ``op("status")`` until ``target`` is no longer pending.

    Returns the grant as ``grant-status --json`` shows it; when
    ``timeout_s`` runs out first, the last pending view of it. Raises
    :class:`SecretError` when the caller has no such grant, or when the
    keeper could not be reached for :data:`ERROR_PATIENCE_S`.
    """
    start = clock()
    failing_since: Optional[float] = None
    told = ""
    told_notes = 0
    while True:
        try:
            result = op("status", all=True, everyone=False)
        except (SecretError, OSError) as exc:
            now = clock()
            failing_since = now if failing_since is None else failing_since
            message = getattr(exc, "message", None) or str(exc)
            if message != told:
                warn(f"grant-wait: keeper not answering ({message}); retrying")
                told = message
            if now - failing_since >= ERROR_PATIENCE_S:
                raise SecretError(
                    f"grant-wait: the keeper did not answer for "
                    f"{int(now - failing_since)}s; giving up",
                    ["  the grant itself is unchanged: grant-status shows it"],
                ) from None
        else:
            failing_since, told = None, ""
            grant = _find(result.get("grants") or [], target)
            if grant is None:
                raise SecretError(
                    f"grant-wait: no grant '{target}' among your grants",
                    ["  list them:  scitex-security secret grant-status --all"],
                )
            told_notes = _tell(grant, told_notes)
            if grant["state"] != "pending":
                return grant
            if timeout_s is not None and clock() - start >= timeout_s:
                return grant
        sleep(interval_s)


def finish(grant: dict) -> int:
    """Say how the wait ended (stderr) and return the exit status."""
    state = grant["state"]
    if state == "pending":
        say(
            f"grant {grant['id']} is still pending "
            f"({grant['seconds_left']}s left to answer)"
        )
        return EXIT_TIMEOUT
    if state == "approved":
        say(
            f"grant {grant['id']} for {grant['name']} is approved; "
            f"{grant['seconds_left']}s left. Use it now:"
        )
        say(f"  scitex-security secret read-granted {grant['name']} | <command>")
    else:
        say(
            f"grant {grant['id']} for {grant['name']} is {state}: {grant['close_reason']}"
        )
        if grant.get("last_refusal"):
            say(f"  last refused answer: {grant['last_refusal']}")
        say("  ask again:  scitex-security secret exec NAME --reason '...' -- CMD")
    return EXIT_BY_STATE.get(state, 1)


def run_wait(
    op: Callable[..., dict],
    target: str,
    interval_s: float,
    timeout: Optional[str],
) -> dict:
    timeout_s = parse_ttl(timeout) if timeout else None
    say(
        f"waiting for the operator's answer to {target} "
        f"(checking every {interval_s:g}s"
        + (f", at most {timeout}" if timeout else "")
        + ")"
    )
    return wait_for_grant(op, target, interval_s=interval_s, timeout_s=timeout_s)


INTERVAL_OPTION = click.option(
    "--interval",
    type=click.IntRange(MIN_INTERVAL_S, MAX_INTERVAL_S),
    default=DEFAULT_INTERVAL_S,
    show_default=True,
    help="Seconds between two checks.",
)
TIMEOUT_OPTION = click.option(
    "--timeout",
    default=None,
    metavar="2h",
    help="Stop waiting after this long (exit 6; the grant stays open). "
    "Default: until the grant leaves pending.",
)


@click.command("grant-wait")
@click.argument("target")
@INTERVAL_OPTION
@TIMEOUT_OPTION
@click.option("--agent", default=None, help="Who asked (as for request).")
@click.option("--json", "as_json", is_flag=True, help="Emit the grant as JSON.")
def wait_cmd(target, interval, timeout, agent, as_json) -> None:
    """Wait until a grant is approved, denied or closed; exit says which.

    TARGET is a grant id (from ``request``) or a secret name (then your
    newest grant for it). stdout carries the final state (or, with
    ``--json``, the grant); exit 0 approved, 3 denied, 4 expired,
    5 revoked or failed, 6 still pending at ``--timeout``, 1 error.

    \b
    Example:
      $ id=$(scitex-security secret request dns-admin --reason "rotate the MX record")
      $ scitex-security secret grant-wait "$id" \\
          && scitex-security secret read-granted dns-admin | consumer --token-stdin
    """
    from ._grant_cli import _fail, keeper

    try:
        grant = run_wait(keeper(agent), target, interval, timeout)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    _STDOUT.emit(json.dumps(grant, indent=2) if as_json else grant["state"])
    sys.exit(finish(grant))


__all__ = [
    "EXIT_BY_STATE",
    "EXIT_TIMEOUT",
    "INTERVAL_OPTION",
    "TIMEOUT_OPTION",
    "finish",
    "run_wait",
    "wait_cmd",
    "wait_for_grant",
]

# EOF
