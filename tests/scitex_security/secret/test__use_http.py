"""scitex_security.secret._use_http / _grant_use: the key-injecting proxy.

Every way the token could come back to the agent, or go somewhere else,
is tried against the REAL keeper engine (real gpg, real grants) and a REAL
HTTPS upstream with its own CA (``_use_upstream``). Each test fails if its
defence is taken out. No mocks; dummy secrets only.
"""

from __future__ import annotations

import base64
import socket
import time

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    HOST_A,
    HOST_B,
    OTHER_AGENT,
    events,
    ge,
    refusal,
)
from _use_fixtures import approve, body_of, keeper_engine, op, store
from _use_upstream import TOKEN, contains_token, http_policy, upstreams  # noqa: F401

from scitex_security.secret._grant_channel import notice_data
from scitex_security.secret._grant_mail import compose
from scitex_security.secret._use_http import Limits, forward, pin_addresses
from scitex_security.secret._use_http_check import check_request
from scitex_security.secret._use_policy import parse_policy, policy_path

NAME = "tmp-api"


@pytest.fixture
def blind(ge, upstreams):
    """(engine, channel, clock, good, evil, wrong, ca): a use-only secret
    for the ``good`` upstream, with an approved 30m grant for CALLER."""
    ca, good, evil, wrong = upstreams
    engine, channel, clock = keeper_engine(ge, ca)
    store(ge, engine, NAME, TOKEN + b"\n", http_policy(good.port))
    approve(engine, channel, NAME)
    return engine, channel, clock, good, evil, wrong, ca


def get(engine, path, caller=CALLER, **fields):
    return op(engine, NAME, "http.forward", caller, method="GET", path=path, **fields)


def code_of(call, *args, **kwargs):
    exc = refusal(call, *args, **kwargs)
    return None if exc is None else exc.code


def message_of(call, *args, **kwargs) -> str:
    exc = refusal(call, *args, **kwargs)
    return "" if exc is None else exc.message


# ------------------------------------------------------------ the happy path
def test_the_keeper_adds_the_credential_and_the_agent_never_gets_it(blind):
    # Arrange
    engine, _, _, good, *_ = blind
    # Act
    answer = get(engine, "/zones/z1", headers={"Accept": "application/json"})
    # Assert
    seen = good.seen()
    assert (
        answer["status"],
        body_of(answer),
        [dict(r["headers"]).get("Authorization") for r in seen],
        seen[0]["path"],
        contains_token(answer) or contains_token(body_of(answer)),
    ) == (
        200,
        b'{"zone": "z1"}',
        [f"Bearer {TOKEN.decode()}"],
        "/api/v1/zones/z1",
        False,
    )


def test_a_post_body_is_forwarded(blind):
    # Arrange
    engine, *_ = blind
    # Act
    answer = op(
        engine,
        NAME,
        "http.forward",
        method="POST",
        path="/post",
        headers=[["Content-Type", "application/json"]],
        body_b64=base64.b64encode(b'{"a": 1}').decode(),
    )
    # Assert
    assert (answer["status"], body_of(answer)) == (
        201,
        b'{"len": 8, "type": "application/json"}',
    )


def test_every_use_is_audited_without_headers_bodies_query_values_or_the_token(blind):
    # Arrange
    engine, *_ = blind
    # Act
    get(engine, "/zones/z1", query="pname=secretvalue1")
    # Assert
    record = [r for r in engine.state.read_audit() if r["event"] == "used"][-1]
    raw = engine.state.audit_path.read_bytes()
    assert (
        {
            k: record[k]
            for k in ("method", "host", "path", "status", "bytes_in", "query_names")
        },
        contains_token(raw),
        b"secretvalue1" in raw,
        b"Accept" in raw or b"Authorization" in raw,
    ) == (
        {
            "method": "GET",
            "host": "localhost",
            "path": "/api/v1/zones/z1",
            "status": 200,
            "bytes_in": 14,
            "query_names": "pname",
        },
        False,
        False,
        False,
    )


# ------------------------------------------------------------- grant rules
def test_without_an_approved_grant_nothing_is_sent(ge, upstreams):
    # Arrange
    ca, good, *_ = upstreams
    engine, channel, clock = keeper_engine(ge, ca)
    store(ge, engine, NAME, TOKEN, http_policy(good.port))
    # Act
    before = code_of(get, engine, "/zones/z1")
    engine.request(NAME, "update the dummy record", "30m", CALLER)  # pending
    pending = code_of(get, engine, "/zones/z1")
    # Assert
    assert (before, pending, good.seen(), "use-refused" in events(engine)) == (
        3,
        3,
        [],
        True,
    )


def test_after_expiry_or_revoke_the_grant_is_useless(blind):
    # Arrange
    engine, channel, clock, good, *_ = blind
    # Act
    clock.advance(31 * 60)
    expired = code_of(get, engine, "/zones/z1")
    approve(engine, channel, NAME)
    engine.revoke(NAME, CALLER)
    revoked = code_of(get, engine, "/zones/z1")
    # Assert
    assert (expired, revoked, good.seen()) == (3, 3, [])


def test_another_agent_or_relay_client_cannot_use_my_grant(ge, upstreams):
    # Arrange
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    store(ge, engine, NAME, TOKEN, http_policy(good.port))
    approve(engine, channel, NAME, caller=HOST_A)
    # Act
    other_host = code_of(get, engine, "/zones/z1", caller=HOST_B)
    other_agent = code_of(get, engine, "/zones/z1", caller=OTHER_AGENT)
    mine = get(engine, "/zones/z1", caller=HOST_A)["status"]
    # Assert
    assert (other_host, other_agent, mine, len(good.seen())) == (3, 3, 200, 1)


def test_a_changed_policy_voids_the_grant(blind):
    # Arrange
    engine, _, _, good, *_ = blind
    path = policy_path(engine.settings.store, NAME + ".gpg")
    path.write_text(path.read_text().replace('"GET /big"', '"GET /**"'))
    # Act
    message = message_of(get, engine, "/zones/z1")
    # Assert
    assert ("void" in message, good.seen()) == (True, [])


def test_a_use_only_secret_is_never_released_even_with_a_grant(blind):
    # Arrange
    engine, *_ = blind
    # Act
    message = message_of(engine.read, NAME, CALLER)
    # Assert
    assert ("use-only" in message, events(engine)[-1]) == (True, "read-refused")


def test_the_question_shows_the_allowed_use(blind):
    # Arrange
    _, channel, _, good, *_ = blind
    ask = channel.asked[-1]
    # Act
    notice = notice_data(ask)
    mails = [compose(ask, language)[1] for language in ("en", "ja")]
    # Assert
    assert (
        f"https://localhost:{good.port}/api/v1" in ask.use,
        "GET /zones/*" in ask.use,
        "never receives the value" in ask.use,
        notice["questions"][0]["text"].startswith("USE ONLY"),
        any(ask.use in line for line in notice["running"]),
        all(ask.use in body for body in mails),
    ) == (True,) * 6


# --------------------------------------------------------------- echoes
@pytest.mark.parametrize("path", ["/echo/headers", "/echo/header-back", "/error"])
def test_a_reply_holding_the_credential_is_refused_whole(blind, path):
    # Arrange: in the body, in a passed header (Location), in an error page
    engine, *_ = blind
    # Act
    exc = refusal(get, engine, path)
    # Assert: nothing of it comes back, not even a redaction mark
    assert (exc is not None, "refused" in exc.message) == (True, True)


def test_only_allow_listed_headers_come_back(blind):
    # Arrange
    engine, *_ = blind
    # Act
    answer = get(engine, "/cookie")
    # Assert
    headers = {k.lower() for k, _ in answer["headers"]}
    assert ("set-cookie" in headers, "x-ratelimit-remaining" in headers) == (
        False,
        True,
    )


@pytest.mark.parametrize(
    "response,expected",
    [
        (None, b""),  # the default: status and headers only
        ({"mode": "json_fields", "fields": ["zone"]}, b'{"zone": "z1"}'),
        ({"mode": "json_fields", "fields": ["missing"]}, b"{}"),
        ({"mode": "body"}, b'{"zone": "z1"}'),
    ],
)
def test_the_policy_decides_how_much_of_the_reply_the_agent_gets(
    ge, upstreams, response, expected
):
    # Arrange
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    policy = http_policy(good.port)
    policy["http"]["response"] = response  # None: the default mode
    store(ge, engine, NAME, TOKEN, policy)
    approve(engine, channel, NAME)
    # Act
    answer = get(engine, "/zones/z1")
    # Assert
    assert (answer["status"], body_of(answer)) == (200, expected)


def test_a_json_field_holding_the_credential_is_refused(ge, upstreams):
    # Arrange: the echo endpoint returns the request headers as JSON fields
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    policy = http_policy(good.port)
    policy["http"]["response"] = {"mode": "json_fields", "fields": ["Authorization"]}
    store(ge, engine, NAME, TOKEN, policy)
    approve(engine, channel, NAME)
    # Act
    exc = refusal(get, engine, "/echo/headers")
    # Assert
    assert exc is not None and "credential" in exc.message


def test_a_compressed_body_is_refused_because_it_cannot_be_checked(blind):
    # Arrange
    engine, *_ = blind
    # Act
    message = message_of(get, engine, "/gzip")
    # Assert
    assert ("encoded body" in message, "use-failed" in events(engine)) == (True, True)


# ------------------------------------------------------------ redirects
def test_a_redirect_to_another_host_is_not_followed(blind):
    # Arrange
    engine, _, _, good, evil, *_ = blind
    # Act
    answer = get(engine, "/redirect")
    # Assert
    assert (
        answer["status"],
        evil.seen(),
        dict(answer["headers"])["Location"].endswith("/steal"),
    ) == (302, [], True)


# ------------------------------------------------- smuggling, host choice
@pytest.mark.parametrize(
    "path",
    [
        "https://localhost/zones/z1",
        "//localhost/zones/z1",
        "zones/z1",
        "/zones/z1 HTTP/1.1\r\nHost: evil",
        "/zones/z1\r\nX-Injected: 1",
        "/zones/z1%0d%0aX-Injected:%201",
        "/zones/%2e%2e/echo/headers",
        "/zones/a%2Fb",
        "/zones/../echo/headers",
        "/zones/a\\b",
        "/zones/z1#frag",
        "/zones/zé",
    ],
)
def test_odd_paths_are_refused_before_anything_is_sent(blind, path):
    # Arrange
    engine, _, _, good, evil, *_ = blind
    # Act
    code = code_of(get, engine, path)
    # Assert
    assert (code, good.seen(), evil.seen()) == (2, [], [])


@pytest.mark.parametrize(
    "headers",
    [
        [["X-Request-Id", "a\r\nAuthorization: Bearer evil"]],
        [["X-Request-Id\r\nEvil", "1"]],
        [["Accept", "a\nb"]],
        [["Accept", "\x00"]],
        [["Bad Name", "1"]],
    ],
)
def test_header_injection_is_refused(blind, headers):
    # Arrange
    engine, _, _, good, *_ = blind
    # Act
    code = code_of(get, engine, "/zones/z1", headers=headers)
    # Assert
    assert (code, good.seen()) == (2, [])


@pytest.mark.parametrize("query", ["a=1\r\nX: 1", "a=1 b", "a=%zz", "a=1#f"])
def test_odd_queries_are_refused(blind, query):
    # Arrange
    engine, _, _, good, *_ = blind
    # Act
    code = code_of(get, engine, "/zones/z1", query=query)
    # Assert
    assert (code, good.seen()) == (2, [])


def test_the_agent_cannot_choose_the_host_scheme_or_auth_headers(blind):
    # Arrange
    engine, _, _, good, evil, *_ = blind
    # Act
    answer = get(
        engine,
        "/zones/z1",
        host=f"localhost:{evil.port}",
        url=f"https://localhost:{evil.port}/",
        scheme="http",
        headers=[
            ["Host", f"localhost:{evil.port}"],
            ["Authorization", "Bearer agent-chosen"],
            ["Transfer-Encoding", "chunked"],
            ["X-Forwarded-Host", "evil"],
        ],
    )
    # Assert
    seen = dict(good.seen()[0]["headers"])
    assert (
        answer["status"],
        evil.seen(),
        seen["Host"],
        seen["Authorization"],
        "Transfer-Encoding" in seen or "X-Forwarded-Host" in seen,
        set(answer["dropped_headers"]) >= {"host", "authorization"},
    ) == (
        200,
        [],
        f"localhost:{good.port}",
        f"Bearer {TOKEN.decode()}",
        False,
        True,
    )


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/zones/a/b"),  # * is one segment
        ("GET", "/zones/"),  # * is not empty
        ("DELETE", "/zones/z1"),
        ("GET", "/other"),
        ("TRACE", "/zones/z1"),
    ],
)
def test_requests_outside_the_allow_list_are_refused(blind, method, path):
    # Arrange
    engine, _, _, good, *_ = blind
    # Act
    code = code_of(op, engine, NAME, "http.forward", method=method, path=path)
    # Assert
    assert (code, good.seen()) == (2, [])


# ------------------------------------------------- DNS, addresses, TLS
def test_a_loopback_upstream_is_refused_unless_listed(ge, upstreams):
    # Arrange
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca, upstream_private_ok=())
    store(ge, engine, NAME, TOKEN, http_policy(good.port))
    approve(engine, channel, NAME)
    # Act
    message = message_of(get, engine, "/zones/z1")
    # Assert
    assert ("non-public" in message, good.seen()) == (True, [])


def _resolver(*addresses):
    def resolve(host, port, *_):
        return [
            (
                socket.AF_INET6 if ":" in a else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (a, port),
            )
            for a in addresses
        ]

    return resolve


@pytest.mark.parametrize(
    "addresses",
    [
        ("93.184.215.14", "10.0.0.7"),  # a public answer mixed with a private one
        ("169.254.169.254",),
        ("::1",),
        ("::ffff:127.0.0.1",),
        ("fd00::1",),
        ("::ffff:0:7f00:1",),  # IPv4-translated
        ("ff02::1",),  # multicast
        ("64:ff9b::7f00:1",),  # NAT64 of 127.0.0.1
        ("64:ff9b:1::a00:1",),
        ("::7f00:1",),  # IPv4-compatible
        ("fec0::1",),  # site-local
        ("2001::1",),  # Teredo
        ("2002:7f00:1::1",),  # 6to4
        ("0.0.0.0",),
    ],
)
def test_non_public_addresses_are_refused(addresses):
    # Arrange
    resolve = _resolver(*addresses)
    # Act
    message = message_of(pin_addresses, "api.example.org", 443, (), resolve)
    # Assert
    assert "non-public" in message


def test_the_name_is_resolved_once_and_the_checked_address_is_used(ge, upstreams):
    # Arrange: a name the system cannot resolve (its certificate is for that
    # name); only the keeper's own, checked answer can reach the server, so a
    # second lookup or a connection by name would fail.
    ca, _, _, named = upstreams
    host = "not-this-host.invalid"
    engine, channel, _ = keeper_engine(ge, ca)
    upstream = f"https://{host}:{named.port}/api/v1"
    store(ge, engine, NAME, TOKEN, http_policy(named.port, upstream=upstream))
    approve(engine, channel, NAME)
    calls = []

    def resolver(name, port, *_):
        calls.append(name)
        if len(calls) > 1:  # a rebinding resolver would answer differently now
            return _resolver("10.9.9.9")(name, port)
        return _resolver("127.0.0.1")(name, port)

    engine.resolve = resolver
    # Act
    status = get(engine, "/zones/z1")["status"]
    # Assert
    assert (status, calls) == (200, [host])


def test_an_unknown_ca_is_refused_with_no_fallback(ge, upstreams):
    # Arrange: the system CAs do not know the test CA
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca=None)
    store(ge, engine, NAME, TOKEN, http_policy(good.port))
    approve(engine, channel, NAME)
    # Act
    message = message_of(get, engine, "/zones/z1")
    # Assert
    assert ("could not be verified" in message, good.seen()) == (True, [])


def test_a_certificate_for_another_name_is_refused(ge, upstreams):
    # Arrange: a trusted CA, but the certificate names another host
    ca, _, _, wrong = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    store(ge, engine, NAME, TOKEN, http_policy(wrong.port))
    approve(engine, channel, NAME)
    # Act
    message = message_of(get, engine, "/zones/z1")
    # Assert
    assert ("could not be verified" in message, wrong.seen()) == (True, [])


# ---------------------------------------------------- size and time limits
def test_an_oversized_response_is_refused_not_cut(blind):
    # Arrange
    engine, *_ = blind
    # Act
    message = message_of(get, engine, "/big")
    # Assert
    assert "refused (not cut)" in message


def test_an_oversized_request_body_is_refused(blind):
    # Arrange
    engine, _, _, good, *_ = blind
    big = base64.b64encode(b"y" * (1024 * 1024 + 1)).decode()
    # Act
    code = code_of(
        op, engine, NAME, "http.forward", method="POST", path="/post", body_b64=big
    )
    # Assert
    assert (code, good.seen()) == (2, [])


@pytest.mark.parametrize("path", ["/slow", "/slowclose", "/slowheaders"])
def test_a_slow_upstream_hits_one_deadline(upstreams, path):
    # Arrange
    ca, good, *_ = upstreams
    use = parse_policy(http_policy(good.port)).http
    limits = Limits(
        timeout_s=3, private_ok=("127.0.0.1/32", "::1/128"), ca_file=str(ca.pem)
    )
    outgoing = check_request(
        use, {"method": "GET", "path": path}, limits.max_request_bytes
    )
    # Act
    started = time.monotonic()
    message = message_of(forward, use, outgoing, TOKEN.decode("ascii"), limits)
    elapsed = time.monotonic() - started
    # Assert: the HTTPS exchange has one three-second budget, plus margin.
    assert ("too slow" in message, elapsed < 5) == (True, True), (message, elapsed)


def test_a_reply_cut_short_by_the_upstream_is_refused(blind):
    # Arrange
    engine, *_ = blind
    # Act
    message = message_of(get, engine, "/hangup")
    # Assert
    assert "ended before the whole response arrived" in message


# ------------------------------------------------- storing the policy
@pytest.mark.parametrize(
    "value", [b"short", b"has space inside it", b"line1\nline2-is-long"]
)
def test_a_value_that_cannot_be_a_header_is_refused_when_stored(ge, upstreams, value):
    # Arrange
    ca, good, *_ = upstreams
    engine, *_ = keeper_engine(ge, ca)
    # Act
    message = message_of(store, ge, engine, NAME, value, http_policy(good.port))
    # Assert
    assert "header" in message


def test_replacing_the_value_without_a_policy_keeps_it_use_only(ge, blind):
    # Arrange: a rotation that forgets --policy
    engine, channel, *_ = blind
    store(ge, engine, NAME, b"dummy-token-rotated-0000", None)
    approve(engine, channel, NAME)
    # Act
    message = message_of(engine.read, NAME, CALLER)
    # Assert
    assert "use-only" in message
