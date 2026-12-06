#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_proxy.py

"""A local base URL for SDKs: ``http://127.0.0.1:PORT/<capability>`` -> keeper.

Most provider SDKs take a base-URL override. Pointed here, each of their
requests becomes one ``http.forward`` call to the keeper, which adds the
credential; the SDK is configured with a dummy key. This process holds no
secret either: it only translates. But it does act on the grant of whoever
started it, so it only answers that person:

* the base URL carries a random 128-bit capability, printed only on this
  process's stdout and compared in constant time;
* the ``Host`` header must name this proxy's own loopback address (a web
  page that rebinds a name to 127.0.0.1 sends its own name);
* on Linux the connecting socket's owner is looked up in ``/proc/net/tcp``
  and must be this process's Unix user;
* it binds to loopback only, accepts origin-form requests only, refuses
  CONNECT and chunked request bodies, and passes at most :data:`MAX_BODY`
  bytes.

Anyone who learns the base URL AND runs as the same Unix user can still use
the grant through it while it lives: that is the same trust the grant
already gives that account.
"""

from __future__ import annotations

import hmac
import http.server
import json
import os
import secrets
import socket
from pathlib import Path
from typing import Optional

from ._common import SecretError

MAX_BODY = 1024 * 1024
LOOPBACK = ("127.0.0.1", "::1")


def _peer_uid(client: "tuple", server_port: int, family: int) -> Optional[int]:
    """The Unix user owning the client end of a loopback TCP connection, from
    ``/proc/net/tcp`` / ``tcp6`` (None when it cannot be found)."""
    client_port = int(client[1])
    want_local = f"{client_port:04X}"
    want_remote = f"{server_port:04X}"
    files = ["/proc/net/tcp6", "/proc/net/tcp"]
    for name in files:
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 8:
                continue
            local, remote, uid = parts[1], parts[2], parts[7]
            if local.rsplit(":", 1)[1] == want_local and (
                remote.rsplit(":", 1)[1] == want_remote
            ):
                return int(uid)
    return None


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "scitex-security-use-proxy"
    protocol_version = "HTTP/1.1"
    name: str = ""
    agent: Optional[str] = None
    capability: str = ""
    hosts: "tuple[str, ...]" = ()
    check_peer: bool = True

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
        """Why this request is not from the proxy's owner, or None."""
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in self.hosts:
            return "wrong Host"
        if self.check_peer:
            uid = _peer_uid(
                self.client_address,
                self.server.server_address[1],
                self.server.address_family,
            )
            if uid != os.getuid():
                return "not this proxy's user"
        prefix = "/" + self.capability
        given = self.path.split("/", 2)[1] if self.path.startswith("/") else ""
        if not hmac.compare_digest(given.encode(), self.capability.encode()):
            return "unknown base URL"
        if self.path != prefix and not self.path.startswith(prefix + "/"):
            return "unknown base URL"
        return None

    def _forward(self) -> None:
        from ._use_client import NoGrantError, http

        why = self._caller_ok()
        if why is not None:
            return self._refuse(403, why)
        path = self.path[len(self.capability) + 1 :] or "/"
        if not path.startswith("/") or path.startswith("//"):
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
        path, _, query = path.partition("?")
        try:
            r = http(
                self.name,
                self.command,
                path,
                query=query,
                headers=list(self.headers.items()),
                body=body,
                agent=self.agent,
            )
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


def make_server(
    name: str,
    bind: str = "127.0.0.1",
    port: int = 0,
    agent: Optional[str] = None,
    capability: Optional[str] = None,
) -> "tuple[http.server.ThreadingHTTPServer, str]":
    """(server, base URL) forwarding to the keeper for ``name``; not yet
    serving. The base URL carries the capability."""
    if bind not in LOOPBACK:
        raise SecretError("serve-proxy binds to loopback only (127.0.0.1 or ::1)")
    capability = capability or secrets.token_urlsafe(16)
    cls = http.server.ThreadingHTTPServer
    if ":" in bind:
        cls = type("Server6", (cls,), {"address_family": socket.AF_INET6})
    server = cls((bind, port), _Handler)
    real = server.server_address[1]
    shown = f"[{bind}]" if ":" in bind else bind
    hosts = (f"{shown}:{real}", f"localhost:{real}")
    server.RequestHandlerClass = type(
        "Handler",
        (_Handler,),
        {
            "name": name,
            "agent": agent,
            "capability": capability,
            "hosts": hosts,
            "check_peer": Path("/proc/net/tcp").exists(),
        },
    )
    server.daemon_threads = True
    return server, f"http://{shown}:{real}/{capability}"


def serve(name: str, bind: str, port: int, agent, on_ready) -> None:
    server, url = make_server(name, bind, port, agent)
    on_ready(url)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


__all__ = ["make_server", "serve"]

# EOF
