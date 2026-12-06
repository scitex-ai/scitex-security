"""Shared helpers for the agent-blind use tests (imported, not a conftest).

The keeper engine runs in this process with the KEEPER keyring and real
gpg (``_grant_fixtures.ge``); secrets are stored through the keeper's own
``put`` operation, with their use policy, exactly as an administrator
would; the operator answers through the fake channel.
"""

from __future__ import annotations

import base64
import tempfile
from pathlib import Path

from _grant_fixtures import CALLER, FakeChannel, FakeClock

from scitex_security.secret._grant_ops import dispatch

REASON = "update the dummy record"


def store(ge, engine, name: str, value: bytes, policy) -> dict:
    """Encrypt ``value`` to the keeper key and ``put`` it with ``policy``."""
    from scitex_security.secret import encrypt

    with tempfile.TemporaryDirectory(dir=str(ge.tmpdir)) as tmp:
        blob = encrypt(
            name if name.endswith(".gpg") else name + ".gpg",
            value,
            store=Path(tmp),
            recipient_dir=ge.recipients,
        ).path.read_bytes()
    return dispatch(
        engine,
        "put",
        {
            "name": name,
            "ciphertext_b64": base64.b64encode(blob).decode(),
            "policy": policy,
            "replace": True,
        },
        CALLER,
        admin=True,
    )


def approve(engine, channel, name: str, caller=CALLER, ttl: str = "30m"):
    grant = engine.request(name, REASON, ttl, caller)
    channel.approve(channel.asked[-1])
    engine.poll(force=True)
    return grant


def op(engine, name: str, operation: str, caller=CALLER, **fields) -> dict:
    return dispatch(engine, operation, dict(fields, name=name), caller)


def body_of(answer: dict) -> bytes:
    return base64.b64decode(answer.get("body_b64") or "")


def keeper_engine(ge, ca=None, clock=None, **changes):
    """(engine, channel, clock) for a keeper that trusts the test CA and may
    reach loopback upstreams (the test servers listen on 127.0.0.1)."""
    channel, clock = FakeChannel(), clock or FakeClock()
    settings = dict(
        upstream_private_ok=("127.0.0.1/32", "::1/128"),
        http_timeout_s=3,
        http_max_response_bytes=1024 * 1024,
    )
    if ca is not None:
        settings["upstream_ca_file"] = ca.pem
    settings.update(changes)
    return ge.engine(channel, clock, **settings), channel, clock


def unix_http(sock: str, method: str, path: str, headers=None) -> "tuple[int, bytes]":
    """(status, body) of one HTTP request over a Unix socket."""
    import http.client
    import socket

    class Conn(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(30)
            self.sock.connect(sock)

    conn = Conn("local")
    try:
        conn.request(method, path, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()
