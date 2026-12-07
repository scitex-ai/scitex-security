#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_broker.py

"""The grant keeper as a service on a Unix socket, its relay and its client.

Why a service: a keeper that runs in the asking process shares its key with
the asker. Run as a dedicated, locked account that alone holds the
restricted key, the keeper becomes a barrier: callers reach it only through
this socket, and what they get is decided by the operator's answer.

Who a caller is -- never taken from the request
    The keeper reads the caller's Unix user and process id from the kernel
    (``SO_PEERCRED``). That decides the caller's role:

    * a user in ``relay_users`` is the **relay**: a login without a shell
      whose SSH keys each force ``relay-grants --client NAME``. The relay
      stamps ``NAME`` on the request, replacing whatever the remote side
      wrote, and passes on only client operations. The keeper binds the
      grant to that name: a request from another key gets another name and
      can neither read nor revoke it.
    * the keeper's own account, root and ``admin_users`` are
      **administrators** (see ``_grant_ops``);
    * any other local user is a client, bound to its Unix user.

    The ``agent`` field in a request is a label the caller chose. It tells
    requests apart; it is never what access is decided on.

Protocol (version 2): one JSON object on one line each way.

    {"v": 2, "op": "request", "agent": "a", "name": "x", "reason": "...", "ttl": "30m"}
    {"ok": true, "grant": {...}}            {"ok": false, "error": "...", "notes": [...]}

Version 2 adds the agent-blind operations ``http.forward`` (``name``,
``method``, ``path``, ``query``, ``headers``, ``body_b64``) and
``ssh.certify`` (``name``, ``public_key``), see ``_grant_use``. A version 1
request gets a refusal that says which side to upgrade; nothing else.

With no socket and no relay configured the same operations run in the
calling process, which is then its own keeper and its own administrator.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import socket
import stat
import struct
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Set

from ._common import MAX_SECRET_BYTES, SecretError, say, warn
from ._grant_engine import GrantEngine
from ._grant_model import Caller, check_agent
from ._grant_ops import CLIENT_OPS, dispatch

PROTOCOL_VERSION = 2
#: The release (of this package) that introduced the current protocol.
PROTOCOL_SINCE = "0.7.0"
#: A stored ciphertext travels base64 in one line (administrators only).
MAX_LINE = 2 * MAX_SECRET_BYTES
#: Nothing a client may send needs more than this (an HTTP body of 1 MiB,
#: base64, plus the request around it).
MAX_CLIENT_LINE = 2 * 1024 * 1024
#: Seconds a caller has to send its request, in total.
REQUEST_DEADLINE_S = 15.0
#: Client connections answered at once; more are told the keeper is busy.
MAX_CONNECTIONS = 16
#: Client connections one Unix user may hold at once (a relay account: all).
MAX_PER_USER = 4
#: Connections kept for administrators (status, revoke), whatever clients do.
ADMIN_RESERVED = 4
#: Seconds a client has to send the first byte of its request.
FIRST_BYTE_S = 2.0


class Admission:
    """Who may open a connection now. Administrators have a pool of their
    own, so idle or slow clients can never lock the operator out; each
    other Unix user may hold at most :data:`MAX_PER_USER` connections."""

    def __init__(self, admin_uids, relay_uids, total=MAX_CONNECTIONS,
                 per_user=MAX_PER_USER, reserved=ADMIN_RESERVED):  # fmt: skip
        self.admin = set(admin_uids) - set(relay_uids)
        self.relay = set(relay_uids)
        self.total, self.per_user, self.reserved = total, per_user, reserved
        self._lock = threading.Lock()
        self._admins = 0
        self._clients: dict = {}

    def admit(self, uid: int):
        """A ticket for :meth:`release`, or None when the caller must wait."""
        with self._lock:
            if uid in self.admin:
                if self._admins >= self.reserved:
                    return None
                self._admins += 1
                return ("admin", uid)
            mine = self._clients.get(uid, 0)
            cap = self.total if uid in self.relay else self.per_user
            if mine >= cap or sum(self._clients.values()) >= self.total:
                return None
            self._clients[uid] = mine + 1
            return ("client", uid)

    def release(self, ticket) -> None:
        with self._lock:
            kind, uid = ticket
            if kind == "admin":
                self._admins -= 1
            else:
                self._clients[uid] -= 1


_CLIENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
#: What the relay passes on, per field. Everything else is dropped.
_CLIENT_FIELDS = (
    "op",
    "agent",
    "name",
    "reason",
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


def version_refusal(request: Any, who: str) -> Optional[SecretError]:
    """A clear refusal for a request in another protocol version."""
    if isinstance(request, dict) and request.get("v") == PROTOCOL_VERSION:
        return None
    got = request.get("v") if isinstance(request, dict) else None
    if isinstance(got, int) and got < PROTOCOL_VERSION:
        return SecretError(
            f"unsupported request: protocol {got}; this {who} speaks protocol "
            f"{PROTOCOL_VERSION}",
            [
                f"  update scitex-security on the asking host to {PROTOCOL_SINCE} "
                "or later"
            ],
        )
    return SecretError(
        f"unsupported request (this {who} speaks protocol {PROTOCOL_VERSION})"
    )


def check_client(name: Optional[str]) -> str:
    """A relay client name: letters, digits and ``. _ -``."""
    if not name or not _CLIENT_RE.fullmatch(str(name)):
        raise SecretError(
            "bad client name: use letters, digits and . _ - (at most 64)", code=2
        )
    return str(name)


def uids(users: Iterable) -> Set[int]:
    """Unix user ids for names or numbers; an unknown name is an error."""
    out = set()
    for user in users:
        text = str(user)
        if text.isdigit():
            out.add(int(text))
            continue
        try:
            out.add(pwd.getpwnam(text).pw_uid)
        except KeyError:
            raise SecretError(f"no such Unix user: {text}") from None
    return out


# -------------------------------------------------------------------- server
def _read_line(
    conn: socket.socket,
    limit: int = MAX_LINE,
    within: float = 300.0,
    first_within: Optional[float] = None,
) -> bytes:
    """One line from ``conn``: at most ``limit`` bytes, ``within`` seconds in
    total (a caller that trickles bytes does not get more time)."""
    deadline = time.monotonic() + within
    first = time.monotonic() + first_within if first_within else None
    chunks, size = [], 0
    while True:
        left = deadline - time.monotonic()
        if first is not None and not chunks:
            left = min(left, first - time.monotonic())
        if left <= 0:
            raise SecretError("request took too long")
        conn.settimeout(left)
        try:
            block = conn.recv(65536)
        except socket.timeout:
            raise SecretError("request took too long") from None
        if not block:
            break
        chunks.append(block)
        size += len(block)
        if size > limit:
            raise SecretError("request too large")
        if b"\n" in block:
            break
    return b"".join(chunks).split(b"\n", 1)[0]


def _peer(conn: socket.socket) -> "tuple[int, int]":
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", raw)
    return uid, pid


def _answer(engine: GrantEngine, conn: socket.socket, roles: dict) -> None:
    try:
        uid, pid = _peer(conn)
        allowed = roles["allowed"]
        if allowed is not None and uid not in allowed:
            raise SecretError(f"Unix user {uid} may not use this keeper")
        from_relay = uid in roles["relay"]
        admin = uid in roles["admin"] and not from_relay
        limit = MAX_LINE if admin else MAX_CLIENT_LINE
        request = json.loads(
            _read_line(conn, limit, REQUEST_DEADLINE_S, None if admin else FIRST_BYTE_S)
            or b"{}"
        )
        refusal = version_refusal(request, "keeper")
        if refusal is not None:
            raise refusal
        op = str(request.get("op") or "")
        agent = check_agent(request.get("agent"))
        if from_relay:
            # The relay wrote this name from its own forced command line.
            client = check_client(request.get("client"))
            if op not in CLIENT_OPS:
                raise SecretError(f"{op}: not available through the relay")
            caller = Caller(agent, uid, pid, host=client, client=client)
        else:
            # Only the relay account may say who a remote caller is. A name
            # from anyone else is refused, not dropped: dropping it would
            # turn a keeper whose relay account is missing or misnamed into
            # one that treats every host as the same caller.
            if "client" in request:
                raise SecretError(
                    f"Unix user {uid} may not name a client: it is not a "
                    "relay account of this keeper",
                    [
                        "  on the keeper: secret_grants.relay_users "
                        "(or serve-grants --relay-user)"
                    ],
                )
            caller = Caller(agent, uid, pid, host=socket.gethostname())
        answer: dict = {"ok": True}
        answer.update(dispatch(engine, op, request, caller, admin=admin))
        if from_relay:
            answer["client"] = caller.client  # whom the keeper took it for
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
        conn.settimeout(REQUEST_DEADLINE_S)
        conn.sendall(json.dumps(answer).encode() + b"\n")
    except OSError:
        pass


def harden_process() -> None:
    """The keeper holds decrypted values in memory: no core dumps, and not
    dumpable (other processes of the same user cannot attach or read its
    memory through /proc)."""
    import ctypes
    import resource

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        warn("could not disable core dumps for the keeper")
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE, 0
            warn("could not mark the keeper non-dumpable")
    except (OSError, AttributeError):
        warn("could not mark the keeper non-dumpable")


def _busy(conn: socket.socket) -> None:
    try:
        conn.settimeout(2.0)
        conn.sendall(
            json.dumps({"ok": False, "error": "the keeper is busy; try again"}).encode()
            + b"\n"
        )
    except OSError:
        pass
    finally:
        conn.close()


def _serve_one(engine, conn, roles, admission, ticket) -> None:
    try:
        with conn:
            _answer(engine, conn, roles)
    finally:
        admission.release(ticket)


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
    relay_uids: Iterable[int] = (),
    admin_uids: Iterable[int] = (),
    stop: Optional[threading.Event] = None,
    on_ready: Optional[Callable[[], Any]] = None,
) -> None:
    """Answer requests on ``socket_path`` until ``stop`` is set.

    The socket is created with ``mode`` (default 0660: this account and its
    group); file permissions decide who can reach the keeper, and
    ``allowed_uids`` narrows it further. ``relay_uids`` are the accounts
    whose requests carry a relay client name; ``admin_uids`` are added to
    the keeper's own account and root as administrators. Each connection
    is answered on its own thread (at most :data:`MAX_CONNECTIONS` at once),
    and agent-blind uses are limited by a :class:`UseLimiter`, so a slow
    upstream never holds up status, revoke or administration.
    """
    if not hasattr(socket, "SO_PEERCRED"):
        raise SecretError("the keeper needs Linux (SO_PEERCRED) to identify callers")
    path = Path(socket_path)
    if not path.parent.is_dir():
        raise SecretError(f"directory {path.parent} does not exist")
    roles = {
        "allowed": allowed_uids,
        "relay": set(relay_uids),
        "admin": {os.getuid(), 0} | set(admin_uids),
    }
    _claim_socket(path)
    harden_process()
    from ._grant_use import UseLimiter
    from ._use_ssh import sweep_stale_agents

    sweep_stale_agents()
    engine.use_limiter = UseLimiter(engine.settings.max_concurrent_uses)
    admission = Admission(roles["admin"], roles["relay"])
    engine.state.prepare()
    records = engine.state.verify_audit()  # a broken record stops the keeper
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
        say(
            f"keeper listening on {path} (mode {mode:o}); "
            f"audit log intact, {records} record(s)"
        )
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
            try:
                ticket = admission.admit(_peer(conn)[0])
            except OSError:
                ticket = None
            if ticket is None:
                _busy(conn)
                continue
            threading.Thread(
                target=_serve_one,
                args=(engine, conn, roles, admission, ticket),
                daemon=True,
            ).start()
    finally:
        server.close()
        path.unlink(missing_ok=True)


# -------------------------------------------------------------------- client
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
    if op not in CLIENT_OPS:
        raise SecretError(f"{op or '(nothing)'}: not available through the relay")
    clean = {k: request[k] for k in _CLIENT_FIELDS if k in request}
    clean.update(v=PROTOCOL_VERSION, client=client)
    if agent:
        clean["agent"] = check_agent(agent)
    answer = _exchange(socket_path, json.dumps(clean).encode(), 300.0)
    answer = _bound_to(answer, client)
    stdout.write(answer + b"\n")
    stdout.flush()


__all__ = [
    "PROTOCOL_SINCE",
    "PROTOCOL_VERSION",
    "call",
    "call_relay",
    "check_client",
    "dispatch",
    "relay",
    "serve",
    "uids",
]

# EOF
