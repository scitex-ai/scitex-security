#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_broker.py

"""The grant keeper as a service on a Unix socket, and its client.

Why a service: a keeper that runs in the asking process shares its key with
the asker. Run as a dedicated, locked account that alone holds the
restricted key, the keeper becomes a barrier: agents can reach it only
through this socket, and what they get is decided by the operator's answer.

Protocol (version 1): the client sends one JSON object on one line, the
keeper answers with one JSON object on one line and closes. The keeper
takes the caller's Unix user and process id from the kernel
(``SO_PEERCRED``), never from the message; the agent name in the message is
the caller's own claim inside that Unix user.

    {"v": 1, "op": "request", "agent": "a", "name": "x", "reason": "...", "ttl": "30m"}
    {"ok": true, "grant": {...}}            {"ok": false, "error": "...", "notes": [...]}

Operations: ``request``, ``status``, ``read`` (answers ``secret_b64``),
``revoke``, ``put`` (store a ciphertext the keeper can open), ``retire``.
With no socket configured the same operations run in the calling process
(:func:`dispatch`), which is its own keeper.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import shutil
import socket
import stat
import struct
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Optional

from ._common import MAX_SECRET_BYTES, SecretError, say, warn
from ._grant_engine import GrantEngine
from ._grant_model import Caller, check_agent, secret_name

PROTOCOL_VERSION = 1
#: One request line: a base64 ciphertext of a capped secret, plus fields.
MAX_LINE = 2 * MAX_SECRET_BYTES
RETIRED_SUBDIR = ".retired"


def _public(engine: GrantEngine, grants) -> list:
    now = engine.clock()
    return [g.public(now) for g in grants]


def _poll(engine: GrantEngine, out: dict) -> None:
    """Settle pending grants before answering; a channel that cannot be read
    is reported, and changes nothing."""
    try:
        engine.poll()
    except SecretError as exc:
        out.setdefault("warnings", []).append(exc.message)


def _put(engine: GrantEngine, payload: dict, caller: Caller) -> dict:
    """Store a ciphertext, once the keeper has proved it can open it."""
    from ._decrypt import staged_plaintext

    name = secret_name(str(payload.get("name") or ""))
    try:
        blob = base64.b64decode(str(payload.get("ciphertext_b64") or ""), validate=True)
    except ValueError:
        raise SecretError("put: the ciphertext is not base64") from None
    if not blob or len(blob) > MAX_SECRET_BYTES:
        raise SecretError("put: the ciphertext is empty or too large")
    store = engine.settings.store
    store.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(store, 0o700)
    target = store / name
    with engine.state.locked():
        now = engine.clock()
        if target.exists() and not payload.get("replace"):
            raise SecretError(
                f"restricted secret '{name}' already exists",
                ["  replace it deliberately:  ... encrypt --restricted --replace"],
            )
        old_umask = os.umask(0o077)
        work = Path(tempfile.mkdtemp(prefix=".incoming.", dir=str(store)))
        try:
            (work / name).write_bytes(blob)
            try:
                with staged_plaintext(work, name):
                    pass
            except SecretError:
                raise SecretError(
                    f"put: the keeper cannot open this ciphertext for '{name}'",
                    [
                        "  encrypt it to the keeper's key:  "
                        "scitex-security secret encrypt --restricted -t NAME.gpg"
                    ],
                ) from None
            os.replace(work / name, target)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            os.umask(old_umask)
        digest = hashlib.sha256(blob).hexdigest()
        engine.state.audit("stored", now, caller=caller, name=name, sha256=digest)
    return {"name": name, "sha256": digest}


def _retire(engine: GrantEngine, payload: dict, caller: Caller) -> dict:
    """Close every grant for a secret and move its ciphertext aside."""
    name = secret_name(str(payload.get("name") or ""))
    target = engine.settings.store / name
    if not target.is_file():
        raise SecretError(f"no restricted secret named '{name}'")
    revoked = engine.revoke(name, caller)
    with engine.state.locked():
        now = engine.clock()
        aside = engine.settings.store / RETIRED_SUBDIR
        aside.mkdir(exist_ok=True, mode=0o700)
        stamp = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ"
        )
        os.replace(target, aside / f"{name}.{stamp}")
        engine.state.audit("retired", now, caller=caller, name=name)
    return {"name": name, "revoked": [g.id for g in revoked]}


def dispatch(engine: GrantEngine, op: str, payload: dict, caller: Caller) -> dict:
    """Run one operation for ``caller`` and return its (JSON-able) result."""
    out: dict = {}
    if op == "request":
        grant = engine.request(
            str(payload.get("name") or ""),
            str(payload.get("reason") or ""),
            payload.get("ttl"),
            caller,
        )
        out["grant"] = grant.public(engine.clock())
    elif op == "status":
        _poll(engine, out)
        out["grants"] = _public(
            engine,
            engine.status(
                None if payload.get("everyone") else caller,
                include_closed=bool(payload.get("all")),
            ),
        )
    elif op == "read":
        _poll(engine, out)
        data = engine.read(str(payload.get("name") or ""), caller)
        out["secret_b64"] = base64.b64encode(data).decode("ascii")
    elif op == "revoke":
        out["grants"] = _public(
            engine,
            engine.revoke(
                payload.get("target"),
                caller,
                everything=bool(payload.get("all")),
                dry_run=bool(payload.get("dry_run")),
            ),
        )
    elif op == "put":
        out.update(_put(engine, payload, caller))
    elif op == "retire":
        out.update(_retire(engine, payload, caller))
    else:
        raise SecretError(f"unknown operation '{op}'", code=2)
    return out


# -------------------------------------------------------------------- server
def _read_line(conn: socket.socket) -> bytes:
    chunks, size = [], 0
    while True:
        block = conn.recv(65536)
        if not block:
            break
        chunks.append(block)
        size += len(block)
        if size > MAX_LINE:
            raise SecretError("request too large")
        if b"\n" in block:
            break
    return b"".join(chunks).split(b"\n", 1)[0]


def _peer(conn: socket.socket) -> "tuple[int, int]":
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", raw)
    return uid, pid


def _answer(engine: GrantEngine, conn: socket.socket, allowed_uids) -> None:
    try:
        uid, pid = _peer(conn)
        if allowed_uids is not None and uid not in allowed_uids:
            raise SecretError(f"Unix user {uid} may not use this keeper")
        request = json.loads(_read_line(conn) or b"{}")
        if not isinstance(request, dict) or request.get("v") != PROTOCOL_VERSION:
            raise SecretError(
                f"unsupported request (this keeper speaks protocol {PROTOCOL_VERSION})"
            )
        caller = Caller(
            check_agent(request.get("agent")), uid, pid, socket.gethostname()
        )
        answer: dict = {"ok": True}
        answer.update(dispatch(engine, str(request.get("op") or ""), request, caller))
    except SecretError as exc:
        answer = {
            "ok": False,
            "error": exc.message,
            "notes": [n if isinstance(n, str) else n[1] for n in exc.notes],
            "code": exc.code,
        }
    except Exception as exc:  # one bad request must not stop the keeper
        answer = {"ok": False, "error": f"bad request ({type(exc).__name__})"}
    try:
        conn.sendall(json.dumps(answer).encode() + b"\n")
    except OSError:
        pass


def _claim_socket(path: Path) -> None:
    """Refuse a path that is not ours to replace; clear a dead socket."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise SecretError(f"{path} exists and is not a socket; refusing to replace it")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(str(path))
    except OSError:
        path.unlink()  # nobody is listening: a leftover
    else:
        raise SecretError(f"a keeper is already listening on {path}")
    finally:
        probe.close()


def serve(
    engine: GrantEngine,
    socket_path: "str | os.PathLike[str]",
    *,
    mode: int = 0o660,
    allowed_uids: Optional[set] = None,
    stop: Optional[threading.Event] = None,
    on_ready: Optional[Callable[[], Any]] = None,
) -> None:
    """Answer requests on ``socket_path`` until ``stop`` is set.

    The socket is created with ``mode`` (default 0660: this account and its
    group); file permissions decide who can reach the keeper, and
    ``allowed_uids`` narrows it further. Requests are answered one at a time.
    """
    if not hasattr(socket, "SO_PEERCRED"):
        raise SecretError("the keeper needs Linux (SO_PEERCRED) to identify callers")
    path = Path(socket_path)
    if not path.parent.is_dir():
        raise SecretError(f"directory {path.parent} does not exist")
    _claim_socket(path)
    engine.state.prepare()
    stop = stop or threading.Event()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        server.bind(str(path))
    finally:
        os.umask(old_umask)
    try:
        os.chmod(path, mode)
        server.listen(16)
        server.settimeout(1.0)
        say(f"keeper listening on {path} (mode {mode:o})")
        if on_ready is not None:
            on_ready()
        complained = ""
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                try:
                    engine.poll()
                    complained = ""
                except SecretError as exc:
                    if exc.message != complained:
                        complained = exc.message
                        warn(complained)
                continue
            with conn:
                conn.settimeout(15.0)
                _answer(engine, conn, allowed_uids)
    finally:
        server.close()
        path.unlink(missing_ok=True)


# -------------------------------------------------------------------- client
def call(
    socket_path: "str | os.PathLike[str]", payload: dict, timeout: float = 300.0
) -> dict:
    """Send one request to the keeper and return its result.

    Raises
    ------
    SecretError
        When the keeper cannot be reached, or refuses.
    """
    message = dict(payload, v=PROTOCOL_VERSION)
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(timeout)
        try:
            conn.connect(str(socket_path))
            conn.sendall(json.dumps(message).encode() + b"\n")
            raw = _read_line(conn)
        except OSError as exc:
            raise SecretError(
                f"cannot reach the keeper at {socket_path} ({type(exc).__name__})",
                ["  is it running?  scitex-security secret serve-grants"],
            ) from None
    finally:
        conn.close()
    return _decode(raw)


def _decode(raw: bytes) -> dict:
    try:
        answer = json.loads(raw)
    except ValueError:
        raise SecretError("the keeper sent an unreadable answer") from None
    if not isinstance(answer, dict) or not answer.get("ok"):
        answer = answer if isinstance(answer, dict) else {}
        raise SecretError(
            str(answer.get("error") or "the keeper refused"),
            list(answer.get("notes") or []),
            int(answer.get("code") or 1),
        )
    return answer


def call_relay(argv, payload: dict, timeout: float = 300.0) -> dict:
    """Send one request through a relay program and return the result.

    The program (typically ``ssh -T grants-client@keeper-host``, an account
    forced to run :func:`relay`) gets the request line on stdin and prints
    the keeper's answer line. Nothing but that one line is sent.
    """
    import subprocess

    line = json.dumps(dict(payload, v=PROTOCOL_VERSION)).encode() + b"\n"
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
    if not first.strip():
        raise SecretError(
            f"the relay gave no answer (exit {proc.returncode})",
            ["  check the relay command (secret_grants.relay) and the keeper"],
        )
    return _decode(first)


def relay(socket_path: "str | os.PathLike[str]", stdin, stdout) -> None:
    """Carry ONE request line from ``stdin`` to the keeper's socket and
    write its answer line to ``stdout``.

    This is the whole remote interface: run it as the forced command of a
    login that has no shell. It reads no arguments from the client, so
    there is nothing to inject; the keeper sees this process's Unix user.
    """
    line = stdin.readline(MAX_LINE + 1)
    if len(line) > MAX_LINE:
        raise SecretError("request too large")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.settimeout(300.0)
        try:
            conn.connect(str(socket_path))
            conn.sendall(line.rstrip(b"\n") + b"\n")
            answer = _read_line(conn)
        except OSError as exc:
            raise SecretError(
                f"cannot reach the keeper at {socket_path} ({type(exc).__name__})"
            ) from None
    finally:
        conn.close()
    stdout.write(answer + b"\n")
    stdout.flush()


__all__ = ["PROTOCOL_VERSION", "call", "call_relay", "dispatch", "relay", "serve"]

# EOF
