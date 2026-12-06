"""scitex_security.secret._use_http_check: what may be sent, in one canonical form.

Paths an upstream could resolve differently from the keeper (servlet stacks
that drop ``;params`` before resolving dots, applications that decode
twice, overlong encodings) must be refused before anything is decrypted:
end to end against the REAL keeper engine and HTTPS upstream, nothing
reaches the upstream. Pure checks are tested directly.
"""

from __future__ import annotations

import pytest
from _grant_fixtures import CALLER, ge, refusal  # noqa: F401
from _use_fixtures import approve, keeper_engine, op, store
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

from scitex_security.secret._use_http_check import (
    allowed_request_headers,
    canonical_path,
    check_query,
    check_request,
)
from scitex_security.secret._use_policy import HttpUse, parse_policy

NAME = "tmp-api"


def _code(call, *args, **kwargs):
    exc = refusal(call, *args, **kwargs)
    return None if exc is None else exc.code


@pytest.fixture
def wild(ge, upstreams):
    """A use-only secret whose policy has '*' and '**' rules, approved."""
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    policy = http_policy(
        good.port, allow=["GET /zones/*", "GET /zones/*/records/**"], allow_broad=True
    )
    store(ge, engine, NAME, TOKEN, policy)
    approve(engine, channel, NAME)
    return engine, good


@pytest.mark.parametrize(
    "path",
    [
        "/zones/..;",
        "/zones/x/records/..;/..;/..;/user/tokens",
        "/zones/x/records/%252e%252e/%252e%252e/user/tokens",
        "/zones/x/records/..;/..;/..;/..;/user/tokens",
        "/zones/x;/records/a",
        "/zones/x/records/..%c0%af..",
        "/zones/X.",
        "/zones/x/records/a/.../b",
        "/zones/x/records/%2e%2e%3b",
        "/zones/x/records/%2e%2e",
        "/zones/x//records/a",
        "/zones/x/records/a%20b",
    ],
)
def test_paths_an_upstream_could_read_differently_are_refused(wild, path):
    # Arrange
    engine, good = wild
    # Act
    code = _code(op, engine, NAME, "http.forward", method="GET", path=path)
    # Assert
    assert (code, good.seen()) == (2, [])


def test_the_canonical_form_is_what_is_sent(wild):
    # Arrange: %41 is a plain letter; the keeper sends it decoded
    engine, good = wild
    # Act
    op(engine, NAME, "http.forward", method="GET", path="/zones/z%41")
    # Assert
    assert good.seen()[0]["path"] == "/api/v1/zones/zA"


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/", ("/", ())),
        ("/a/b/", ("/a/b/", ("a", "b", ""))),
        ("/a%7Eb", ("/a~b", ("a~b",))),
        ("/a%40b", ("/a@b", ("a@b",))),
    ],
)
def test_plain_escapes_are_decoded_into_one_canonical_path(path, expected):
    # Arrange
    # Act
    got = canonical_path(path)
    # Assert
    assert got == expected


def test_a_root_rule_matches_the_root_path():
    # Arrange
    use = parse_policy(
        {"http": {"upstream": "https://a.example", "allow": ["GET /"]}}
    ).http
    # Act
    out = check_request(use, {"method": "GET", "path": "/"}, 1024)
    # Assert
    assert out.path == "/"


@pytest.mark.parametrize(
    "query", ["a=1&_method=DELETE", "x=%0d%0a", "X-HTTP-Method-Override=PUT", "a%00=1"]
)
def test_method_overrides_and_control_characters_in_queries_are_refused(query):
    # Arrange
    # Act
    code = _code(check_query, query)
    # Assert
    assert code == 1


def test_query_names_are_returned_for_the_audit():
    # Arrange
    # Act
    _, names = check_query("page=2&name=x&page=3")
    # Assert
    assert names == ("name", "page")


def test_a_rule_can_limit_the_query_parameter_names():
    # Arrange
    use = parse_policy(
        {"http": {"upstream": "https://a.example", "allow": ["GET /zones ?name,page"]}}
    ).http
    # Act
    ok = check_request(use, {"method": "GET", "path": "/zones", "query": "name=x"}, 9)
    other = _code(
        check_request, use, {"method": "GET", "path": "/zones", "query": "debug=1"}, 9
    )
    # Assert
    assert (ok.query_names, other) == (("name",), 1)


def test_keeper_headers_named_in_pass_headers_are_still_never_passed():
    # Arrange: a policy built around the parser, naming the keeper's headers
    use = HttpUse(
        host="a.example",
        port=443,
        base="",
        header_name="X-Key",
        header_template="{secret}",
        allow=(("GET", ("x",), None),),
        pass_headers=("authorization", "host", "transfer-encoding", "x-key"),
    )
    # Act
    allowed = allowed_request_headers(use)
    # Assert
    assert allowed & {"authorization", "host", "transfer-encoding", "x-key"} == set()


@pytest.mark.parametrize(
    "path,reason",
    [
        ("/zones/a;b", "(no ;)"),  # the character check, before any decoding
        ("/zones/a%252e", "an encoded % is not allowed"),
        ("/zones/a%3bb", "no encoded"),  # the check after decoding
    ],
)
def test_each_path_check_refuses_on_its_own(path, reason):
    # Arrange
    # Act
    exc = refusal(canonical_path, path)
    # Assert
    assert reason in exc.message


@pytest.mark.parametrize(
    "body,ctype",
    [
        (b"name=x&_method=DELETE", "application/x-www-form-urlencoded"),
        (b'{"_method": "DELETE"}', "application/json"),
        (b"X-HTTP-Method-Override=PUT", "application/x-www-form-urlencoded"),
    ],
)
def test_method_overrides_in_a_body_are_refused(body, ctype):
    # Arrange
    import base64

    use = parse_policy(
        {"http": {"upstream": "https://a.example", "allow": ["POST /items"]}}
    ).http
    request = {
        "method": "POST",
        "path": "/items",
        "headers": [["Content-Type", ctype]],
        "body_b64": base64.b64encode(body).decode(),
    }
    # Act
    exc = refusal(check_request, use, request, 1024)
    # Assert
    assert "method-override" in exc.message


def test_a_method_override_header_is_refused_not_just_dropped():
    # Arrange
    use = parse_policy(
        {"http": {"upstream": "https://a.example", "allow": ["POST /items"]}}
    ).http
    request = {
        "method": "POST",
        "path": "/items",
        "headers": [["X-HTTP-Method-Override", "DELETE"]],
    }
    # Act
    exc = refusal(check_request, use, request, 1024)
    # Assert
    assert "method-override" in exc.message
