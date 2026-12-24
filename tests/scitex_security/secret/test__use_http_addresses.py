"""Which addresses of an upstream the key-injecting proxy connects to.

A name can have several addresses (``localhost``: ``::1`` and ``127.0.0.1``).
The next one is tried only when no connection came up, and never one that
was not checked. Real sockets, a real keeper engine and a real HTTPS server.
"""

from __future__ import annotations

import socket
import time

import pytest
from _grant_fixtures import CALLER, ge, refusal  # noqa: F401
from _use_fixtures import approve, keeper_engine, op, store
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

from scitex_security.secret._use_http import _PinnedHTTPS, tls_context

NAME = "tmp-api"


def _answers(*addresses):
    """A resolver that gives these addresses for every name."""

    def resolve(host, port, *_):
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (address, port),
            )
            for address in addresses
        ]

    return resolve


@pytest.fixture
def ask(ge, upstreams):  # noqa: F811
    """``ask(server, addresses, private_ok)``: one request to ``server``."""

    def run(server, addresses, private_ok=("127.0.0.1/32", "::1/128")):
        engine, channel, _ = keeper_engine(
            ge, upstreams[0], upstream_private_ok=private_ok
        )
        store(ge, engine, NAME, TOKEN, http_policy(server.port))
        approve(engine, channel, NAME)
        engine.resolve = _answers(*addresses)
        return op(engine, NAME, "http.forward", CALLER, method="GET", path="/zones/z1")

    return run


@pytest.fixture
def second_listener(upstreams):  # noqa: F811
    """``second_listener(server)``: a socket on 127.0.0.2, same port."""
    opened = []

    def listen(server):
        sock = socket.create_server(("127.0.0.2", server.port))
        sock.settimeout(0.5)
        opened.append(sock)
        return sock

    yield listen
    for sock in opened:
        sock.close()


def _was_reached(listener) -> bool:
    try:
        listener.accept()[0].close()
    except TimeoutError:
        return False
    return True


def test_the_next_checked_address_is_tried_when_the_first_refuses(ask, upstreams):  # noqa: F811
    # Arrange: the server listens on 127.0.0.1 only
    _, good, *_ = upstreams
    # Act
    answer = ask(good, ["::1", "127.0.0.1"])
    # Assert
    assert answer["status"] == 200


def test_a_forbidden_second_address_is_never_reached(ask, upstreams, second_listener):  # noqa: F811
    # Arrange: the first address refuses, the second is not in private_ok
    _, good, *_ = upstreams
    listener = second_listener(good)
    # Act
    exc = refusal(ask, good, ["::1", "127.0.0.2"])
    # Assert
    assert ("non-public" in exc.message, _was_reached(listener)) == (True, False)


def test_a_forbidden_second_address_stops_the_allowed_first_one(ask, upstreams):  # noqa: F811
    # Arrange
    _, good, *_ = upstreams
    # Act
    exc = refusal(ask, good, ["127.0.0.1", "127.0.0.2"])
    # Assert
    assert ("non-public" in exc.message, good.seen()) == (True, [])


def test_a_failing_certificate_is_not_followed_by_another_address(
    ask,
    upstreams,  # noqa: F811
    second_listener,
):
    # Arrange: both addresses are allowed; the first has a certificate for
    # another name
    *_, wrong = upstreams
    listener = second_listener(wrong)
    # Act
    exc = refusal(ask, wrong, ["127.0.0.1", "127.0.0.2"], ("127.0.0.0/8",))
    # Assert
    assert ("certificate" in exc.message, _was_reached(listener)) == (True, False)


def test_when_every_address_refuses_the_request_fails(ask, upstreams):  # noqa: F811
    # Arrange: nothing listens on 127.0.0.3 and ::1
    _, good, *_ = upstreams
    # Act
    exc = refusal(ask, good, ["::1", "127.0.0.3"], ("127.0.0.0/8", "::1/128"))
    # Assert
    assert "ConnectionRefusedError" in exc.message


def test_a_silent_first_address_leaves_time_for_the_second(upstreams):  # noqa: F811
    # Arrange: a full accept queue on 127.0.0.2 answers no new connection
    ca, good, *_ = upstreams
    silent = socket.create_server(("127.0.0.2", good.port), backlog=0)
    fill = []
    for _ in range(4):
        sock = socket.socket()
        sock.setblocking(False)
        sock.connect_ex(("127.0.0.2", good.port))
        fill.append(sock)
    conn = _PinnedHTTPS(
        "localhost",
        good.port,
        ("127.0.0.2", "127.0.0.1"),
        tls_context(str(ca.pem)),
        timeout=2.0,
    )
    start = time.monotonic()
    # Act
    conn.connect()
    peer, took = conn.sock.getpeername()[0], time.monotonic() - start
    for sock in [conn, silent, *fill]:
        sock.close()
    # Assert
    assert (peer, 0.5 < took < 2.0) == ("127.0.0.1", True)
