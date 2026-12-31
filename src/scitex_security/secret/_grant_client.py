#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_client.py

"""Reaching the grant keeper: from this host (its Unix socket), from
another host (a relay program, normally ssh), and the relay's forced
command itself. The protocol and the server are in ``_grant_broker``.
"""

from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path
from typing import Optional

from ._common import SecretError
from ._grant_broker import (
    MAX_CLIENT_LINE,
    MAX_LINE,
    PROTOCOL_SINCE,
    PROTOCOL_VERSION,
    _read_line,
    check_client,
    version_refusal,
)
from ._grant_model import check_agent
from ._grant_ops import CLIENT_OPS

#: What the relay passes on, per field. Everything else is dropped.
_CLIENT_FIELDS = (
    "op",
    "agent",
    "name",
    "reason",
    "grant_id",
    "script_sha",
    "ttl",
    "target",
    "all",
    "dry_run",
    # agent-blind use (protocol 2)
    "method",
    "path",
    "query",
    "headers",
    "body_b64",
    "public_key",
)


def _decode(raw: bytes) -> dict:
    try:
        answer = json.loads(raw)
    except ValueError:
        raise SecretError("the keeper sent an unreadable answer") from None
    if not isinstance(answer, dict) or not answer.get("ok"):
        answer = answer if isinstance(answer, dict) else {}
        error = str(answer.get("error") or "the keeper refused")
        notes = list(answer.get("notes") or [])
        if error.startswith("unsupported request") and not notes:
            # An older keeper or relay: it cannot know what this client needs.
            notes = [
                f"  this client speaks protocol {PROTOCOL_VERSION}; update "
                f"scitex-security on the keeper to {PROTOCOL_SINCE} or later"
            ]
        raise SecretError(error, notes, int(answer.get("code") or 1))
    return answer


def _exchange(socket_path, line: bytes, timeout: float) -> bytes:
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(timeout)
        try:
            conn.connect(str(socket_path))
            conn.sendall(line.rstrip(b"\n") + b"\n")
            return _read_line(conn, MAX_LINE, timeout)
        except OSError as exc:
            raise SecretError(
                f"cannot reach the keeper at {socket_path} ({type(exc).__name__})",
                ["  is it running?  scitex-security secret serve-grants"],
            ) from None
    finally:
        conn.close()


def call(
    socket_path: "str | os.PathLike[str]", payload: dict, timeout: float = 300.0
) -> dict:
    """Send one request to the keeper and return its result.

    Raises
    ------
    SecretError
        When the keeper cannot be reached, or refuses.
    """
    line = json.dumps(dict(payload, v=PROTOCOL_VERSION)).encode()
    return _decode(_exchange(socket_path, line, timeout))


def call_relay(
    argv,
    payload: dict,
    timeout: float = 300.0,
    backoff_file: "Optional[os.PathLike[str]]" = None,
    attempts: Optional[int] = None,
    base_delay: Optional[float] = None,
) -> dict:
    """Send one request through a relay program and return the result.

    The program (typically ``ssh -T grants-client@keeper-host``, an account
    forced to run :func:`relay`) gets the request line on stdin and prints
    the keeper's answer line. Nothing but that one line is sent.

    When the transport fails (no answer, exit 255) the call is tried again
    after jittered exponential delays, ``attempts`` times in all. Once a call
    has failed, ``backoff_file`` holds a cool-down that later calls wait out
    without connecting (``_relay_backoff``), so one agent cannot keep a
    fleet's shared address throttled by the keeper host's sshd.
    """
    import subprocess

    from . import _relay_backoff as rb

    backoff = rb.Backoff(Path(backoff_file) if backoff_file else None)
    backoff.check()
    tries = max(1, rb.ATTEMPTS if attempts is None else attempts)
    base = rb.BASE_DELAY_S if base_delay is None else base_delay
    line = json.dumps(dict(payload, v=PROTOCOL_VERSION)).encode() + b"\n"
    for attempt in range(1, tries + 1):
        if attempt > 1:
            time.sleep(rb.delay(attempt - 1, base=base))
        try:
            proc = subprocess.run(
                [os.path.expanduser(argv[0]), *argv[1:]],
                input=line,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SecretError(
                f"cannot reach the keeper through the relay ({type(exc).__name__})"
            ) from None
        first = proc.stdout.split(b"\n", 1)[0]
        if not rb.is_transport_failure(proc.returncode, first):
            break
    else:
        wait = backoff.failed()
        raise SecretError(
            f"the relay gave no answer after {tries} tries (exit {proc.returncode})",
            [
                "  check the relay command (secret_grants.relay) and the keeper",
                f"  later calls wait {int(wait)} s before trying again",
            ],
        )
    if not first.strip():
        raise SecretError(
            f"the relay gave no answer (exit {proc.returncode})",
            ["  check the relay command (secret_grants.relay) and the keeper"],
        )
    backoff.succeeded()
    return _decode(first)


def _bound_to(answer: bytes, client: str) -> bytes:
    """The keeper's answer, or a refusal when the keeper did not take the
    request for ``client``. A keeper that does not know this account as a
    relay must never look like a working one."""
    try:
        parsed = json.loads(answer)
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        return json.dumps(
            {"ok": False, "error": "the keeper sent an unreadable answer"}
        ).encode()
    if parsed.get("ok") and parsed.get("client") != client:
        return json.dumps(
            {
                "ok": False,
                "error": (
                    f"the keeper did not bind this request to client "
                    f"'{client}': nothing was passed on"
                ),
                "notes": [
                    "  on the keeper: is this account in secret_grants.relay_users?"
                ],
                "code": 1,
            }
        ).encode()
    return answer


def relay(
    socket_path: "str | os.PathLike[str]",
    stdin,
    stdout,
    *,
    client: str,
    agent: Optional[str] = None,
    reviewed_script: Optional[str] = None,
) -> None:
    """Carry ONE request from ``stdin`` to the keeper and write its answer.

    This is the whole remote interface: the forced command of a login that
    has no shell. ``client`` (and ``agent``, when given) come from that
    command line, i.e. from the SSH key the keeper's administrator
    installed, and REPLACE whatever the remote side sent. Only client
    operations and their known fields are passed on.
    """
    client = check_client(client)
    line = stdin.readline(MAX_CLIENT_LINE + 1)
    if len(line) > MAX_CLIENT_LINE:
        raise SecretError("request too large")
    try:
        request = json.loads(line or b"{}")
    except ValueError:
        raise SecretError("the request is not JSON") from None
    refusal = version_refusal(request, "relay")
    if refusal is not None:
        raise refusal
    op = str(request.get("op") or "")
    if op not in CLIENT_OPS and op != "script.bound":
        raise SecretError(f"{op or '(nothing)'}: not available through the relay")
    clean = {k: request[k] for k in _CLIENT_FIELDS if k in request}
    clean.update(v=PROTOCOL_VERSION, client=client)
    if agent:
        clean["agent"] = check_agent(agent)
        clean["fixed_agent"] = True  # never copied from the remote request
    if op == "script.bound":
        if set(request) - {
            "v",
            "op",
            "name",
            "agent",
            "grant_id",
            "reason",
            "script_sha",
        }:
            raise SecretError("only the fixed RUN argument is allowed")
        from ._grant_script import run_reviewed

        if not agent or not reviewed_script:
            raise SecretError("dedicated script relay required")
        clean["op"] = "script.claim"

        def claim():
            raw = _exchange(socket_path, json.dumps(clean).encode(), 300.0)
            return _decode(_bound_to(raw, client))

        status = run_reviewed(reviewed_script, clean, claim)
        stdout.write(json.dumps({"ok": True, "status": status}).encode() + b"\n")
        return
    answer = _exchange(socket_path, json.dumps(clean).encode(), 300.0)
    answer = _bound_to(answer, client)
    stdout.write(answer + b"\n")
    stdout.flush()


def _ids_only(answer: bytes) -> bytes:
    """The keeper's list cut to its grant ids; anything unexpected is an error
    without the keeper's text, so nothing else can pass."""
    try:
        got = json.loads(answer)
        ids = [str(grant["id"]) for grant in got["grants"]] if got["ok"] else None
    except (ValueError, KeyError, TypeError):
        ids = None
    if ids is None:
        raise SecretError("the keeper did not list the pending requests")
    return json.dumps({"ok": True, "grants": [{"id": i} for i in ids]}).encode()


def relay_review(
    socket_path: "str | os.PathLike[str]", stdin, stdout, pending_only: bool = False
) -> None:
    """Carry ONE console request from ``stdin`` to the keeper (forced command).

    The forced command of the review login used by the operator console on
    another host (scitex.ai). Only the review operations and their fields
    pass; the keeper treats the request as a review account's, so the
    login must be in ``secret_grants.review_users`` and in neither
    ``relay_users`` nor ``admin_users``. A keeper that does not take it for
    a review account refuses every operation.

    ``pending_only`` is for a second login that must only notice that a
    request waits (a notifier): listing is the one operation that passes, and
    the answer is cut to the grant ids. That login learns no secret name,
    agent or reason, and cannot refuse a request, which needs no code.
    """
    from ._grant_review import REVIEW_FIELDS, REVIEW_OPS

    line = stdin.readline(MAX_CLIENT_LINE + 1)
    if len(line) > MAX_CLIENT_LINE:
        raise SecretError("request too large")
    try:
        request = json.loads(line or b"{}")
    except ValueError:
        raise SecretError("the request is not JSON") from None
    if not isinstance(request, dict):
        raise SecretError("the request is not a JSON object")
    refusal = version_refusal(request, "relay")
    if refusal is not None:
        raise refusal
    op = str(request.get("op") or "")
    if op not in REVIEW_OPS:
        raise SecretError(
            f"{op or '(nothing)'}: not available through the review relay"
        )
    if pending_only and op != "review.pending":
        raise SecretError(f"{op}: this login may only list pending requests")
    clean = {
        k: request[k]
        for k in REVIEW_FIELDS
        if k in request and isinstance(request[k], str)
    }
    clean["agent"] = check_agent(clean.get("agent") or "operator-console")
    clean["v"] = PROTOCOL_VERSION
    answer = _exchange(socket_path, json.dumps(clean).encode(), 30.0)
    if pending_only:
        answer = _ids_only(answer)
    stdout.write(answer + b"\n")
    stdout.flush()


__all__ = ["call", "call_relay", "relay", "relay_review"]

# EOF
