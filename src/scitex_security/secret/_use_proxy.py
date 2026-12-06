#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_proxy.py

"""A local base URL for SDKs: ``http://127.0.0.1:PORT`` -> keeper -> upstream.

Most provider SDKs take a base-URL override. Pointed here, each of their
requests becomes one ``http.forward`` call to the keeper, which adds the
credential; the SDK is configured with a dummy key. This process holds no
secret either: it only translates.

Bound to loopback only. It accepts origin-form requests (``GET /path``),
refuses absolute-form and CONNECT (it is not a general proxy), and passes
at most :data:`MAX_BODY` bytes of request body. Headers the keeper does
not pass on are dropped there.
"""

from __future__ import annotations

import http.server
import json
from typing import Optional

from ._common import SecretError

MAX_BODY = 1024 * 1024
LOOPBACK = ("127.0.0.1", "::1", "localhost")


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "scitex-security-use-proxy"
    protocol_version = "HTTP/1.1"
    name: str = ""
    agent: Optional[str] = None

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

    def _forward(self) -> None:
        from ._use_client import NoGrantError, http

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
    name: str, bind: str = "127.0.0.1", port: int = 0, agent: Optional[str] = None
) -> http.server.ThreadingHTTPServer:
    """A server (not yet serving) that forwards to the keeper for ``name``."""
    if bind not in LOOPBACK:
        raise SecretError("serve-proxy binds to loopback only (127.0.0.1 or ::1)")
    handler = type("Handler", (_Handler,), {"name": name, "agent": agent})
    cls = http.server.ThreadingHTTPServer
    if ":" in bind:
        import socket

        cls = type("Server6", (cls,), {"address_family": socket.AF_INET6})
    server = cls((bind, port), handler)
    server.daemon_threads = True
    return server


def serve(name: str, bind: str, port: int, agent, on_ready) -> None:
    server = make_server(name, bind, port, agent)
    host, real_port = server.server_address[:2]
    on_ready(f"http://{'[' + host + ']' if ':' in host else host}:{real_port}")
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


__all__ = ["make_server", "serve"]

# EOF
