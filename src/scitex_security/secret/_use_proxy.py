#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_proxy.py

"""A local endpoint for SDKs that forwards each request through the keeper.

Pointed here, each request becomes one ``http.forward`` call to the keeper,
which adds the credential; the client is configured with a dummy key. This
process holds no secret: it only translates. It acts on the grant of
whoever started it, so it must answer that user only.

Default: a **Unix socket** in a new 0700 directory owned by the user. The
kernel tells the proxy who connects (``SO_PEERCRED``); a connection from
any other Unix user is refused, and a platform without ``SO_PEERCRED``
refuses to start (fail closed). Use it with ``curl --unix-socket PATH`` or
an HTTP client that can talk to a Unix socket.

``--tcp``: for clients that need a TCP base URL. It binds loopback only,
on a random port, and requires a key in the ``X-Scitex-Proxy-Key`` header
on every request, compared in constant time. The key is written to a 0600
file in the 0700 directory and is never part of a URL (URLs end up in
process lists and shell histories). The Host header must name the proxy's
own address. TCP connections carry no kernel identity, so in this mode the
key is the barrier: keep the file private.

Both modes accept origin-form requests only, refuse CONNECT and chunked
request bodies, and pass at most :data:`MAX_BODY` bytes.
"""

from __future__ import annotations

import hmac
import http.server
import json
import os
import secrets
import shutil
import signal
import socket
import socketserver
import struct
import tempfile
from pathlib import Path
from typing import Optional

from ._common import SecretError

MAX_BODY = 1024 * 1024
KEY_HEADER = "X-Scitex-Proxy-Key"
#: Short base: a Unix socket path is limited to about 108 bytes.
SOCKET_BASE = "/tmp" if Path("/tmp").is_dir() else None


def _peer_uid(conn: socket.socket) -> Optional[int]:
    """The connecting process's Unix user, from the kernel (None if unknown)."""
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        raw = conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
    except OSError:
        return None
    return struct.unpack("3i", raw)[1]


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "scitex-security-use-proxy"
    protocol_version = "HTTP/1.1"
    name: str = ""
    agent: Optional[str] = None
    key: str = ""  # TCP mode only
    hosts: "tuple[str, ...]" = ()  # TCP mode only

    def address_string(self) -> str:  # a Unix socket has no client address
        return "local"

    def log_message(self, fmt, *args):  # the keeper audits; stay quiet
        return

    def _refuse(self, status: int, message: str) -> None:
        body = json.dumps({"error": message}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _caller_ok(self) -> Optional[str]:
        if self.key:  # TCP: the key header and our own Host
            host = (self.headers.get("Host") or "").strip().lower()
            if host not in self.hosts:
                return "wrong Host"
            given = self.headers.get(KEY_HEADER) or ""
            if not hmac.compare_digest(given.encode(), self.key.encode()):
                return f"missing or wrong {KEY_HEADER}"
            return None
        if _peer_uid(self.connection) != os.getuid():  # Unix socket: the kernel
            return "not this proxy's user"
        return None

    def _forward(self) -> None:
        from ._use_client import NoGrantError, http

        why = self._caller_ok()
        if why is not None:
            return self._refuse(403, why)
        if not self.path.startswith("/") or self.path.startswith("//"):
            return self._refuse(400, "origin-form requests only (GET /path)")
        if self.headers.get("Transfer-Encoding"):
            return self._refuse(411, "send a Content-Length, not chunked bodies")
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._refuse(400, "bad Content-Length")
        if size < 0 or size > MAX_BODY:
            return self._refuse(413, f"request body over {MAX_BODY} bytes")
        body = self.rfile.read(size) if size else b""
        path, _, query = self.path.partition("?")
        headers = [
            (k, v) for k, v in self.headers.items() if k.lower() != KEY_HEADER.lower()
        ]
        try:
            r = http(self.name, self.command, path, query=query, headers=headers,
                     body=body, agent=self.agent)  # fmt: skip
        except NoGrantError as exc:
            return self._refuse(403, exc.message)
        except SecretError as exc:
            return self._refuse(502 if exc.code == 1 else 400, exc.message)
        self.send_response(r.status, r.reason or None)
        for k, v in r.headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(r.body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(r.body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _forward

    def do_CONNECT(self):
        self._refuse(405, "not a general proxy")


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def private_dir() -> Path:
    """A new directory only this user can enter."""
    d = Path(tempfile.mkdtemp(prefix="scitex-proxy-", dir=SOCKET_BASE))
    os.chmod(d, 0o700)
    return d


def make_server(name: str, agent: Optional[str] = None, tcp: bool = False,
                directory: Optional[Path] = None):  # fmt: skip
    """(server, where, directory). ``where`` is the socket path, or for TCP
    the base URL; in TCP mode the key is in ``directory/key``."""
    directory = directory or private_dir()
    handler = {"name": name, "agent": agent}
    if not tcp:
        if not hasattr(socket, "SO_PEERCRED"):
            raise SecretError("serve-proxy needs SO_PEERCRED (Linux) for its Unix socket; "
                              "use --tcp with the key header instead")  # fmt: skip
        path = directory / "proxy.sock"
        server = _UnixServer(str(path), type("Handler", (_Handler,), handler))
        os.chmod(path, 0o600)
        return server, str(path), directory
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    key = secrets.token_urlsafe(24)
    key_file = directory / "key"
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"{KEY_HEADER}: {key}\n")  # a header line: curl -H @FILE
    handler.update(key=key, hosts=(f"127.0.0.1:{port}", f"localhost:{port}"))
    server.RequestHandlerClass = type("Handler", (_Handler,), handler)
    server.daemon_threads = True
    return server, f"http://127.0.0.1:{port}", directory


def serve(name: str, agent, tcp: bool, on_ready) -> None:
    """Serve until SIGTERM / Ctrl-C; the private directory never outlives it.

    SIGTERM raises ``SystemExit`` wherever the main thread is. Everything
    from creating the directory to serving is therefore inside the ``try``:
    a caller that stops the proxy as soon as it has read the printed socket
    lands while ``on_ready`` is still running, and the directory must go
    then too. The first SIGTERM makes later ones ignored, so a second one
    cannot cut the removal short.
    """

    def stop(*_):  # SIGTERM ends it like Ctrl-C, so the directory is removed
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise SystemExit(0)

    previous = signal.signal(signal.SIGTERM, stop)
    server = directory = None
    try:
        # Held back for the instant between creating the directory and
        # knowing its name; delivered right after (the finally removes it).
        held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
        try:
            directory = private_dir()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        server, where, _ = make_server(name, agent, tcp, directory)
        on_ready(where, directory)
        server.serve_forever(poll_interval=0.5)
    finally:
        try:
            if server is not None:
                server.server_close()
            if directory is not None:
                shutil.rmtree(directory, ignore_errors=True)
        finally:
            signal.signal(signal.SIGTERM, previous)


__all__ = ["KEY_HEADER", "make_server", "serve"]

# EOF
