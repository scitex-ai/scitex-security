"""scitex_security.secret._use_policy: what a stored secret may be used for.

A policy is checked when the secret is stored; these are the shapes that
must never be accepted, because each would let the credential be sent
somewhere the operator did not see in the question.
"""

from __future__ import annotations

import pytest

from scitex_security.secret import SecretError
from scitex_security.secret._use_policy import parse_policy


def _http(**changes) -> dict:
    section = {
        "upstream": "https://api.example.org/v4",
        "allow": ["GET /zones/*"],
    }
    section.update(changes)
    return {"http": section}


def _message(data) -> str:
    try:
        parse_policy(data)
    except SecretError as exc:
        return exc.message
    return ""


@pytest.mark.parametrize(
    "upstream",
    [
        "http://api.example.org",  # plain HTTP
        "https://*.example.org",  # wildcard host
        "https://api.*",
        "https://user:pw@api.example.org",  # user info
        "https://api.example.org@evil.example",
        "https://api.example.org/v4?x=1",  # query
        "https://api.example.org/#f",
        "https://203.0.113.9",  # an address: the certificate names a host
        "https://api.example.org:0",
        "https://api.example.org:99999",
        "https://api.example.org/../x",
        "https://api.example.org\\@evil",
        "ftp://api.example.org",
        "",
    ],
)
def test_an_upstream_that_is_not_one_exact_https_host_is_refused(upstream):
    # Arrange
    data = _http(upstream=upstream)
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("http.upstream")


@pytest.mark.parametrize(
    "rule",
    [
        "GET zones",  # no leading slash
        "FETCH /zones",
        "get /zones",
        "GET /zones/**/x",  # ** only at the end
        "GET /zones/a*",  # * is a whole segment
        "GET /zones/../x",
        "GET /zones/ /x",
    ],
)
def test_a_bad_allow_rule_is_refused(rule):
    # Arrange
    data = _http(allow=[rule])
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("http.allow")


@pytest.mark.parametrize(
    "header",
    [
        "Authorization: Bearer",  # no placeholder
        "Authorization: {secret} {secret}",
        "Bad Name: {secret}",
        "Authorization {secret}",
        "X-Key: {secret}\r\nX-Other: 1",
    ],
)
def test_a_bad_header_template_is_refused(header):
    # Arrange
    data = _http(header=header)
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("http.header")


@pytest.mark.parametrize(
    "data,start",
    [
        ({"release": "never"}, "use policy: release: never needs a use"),
        ({"release": "sometimes"}, "use policy: release"),
        ({"surprise": 1}, "use policy: unknown"),
        (dict(_http(), ssh_cert={"principals": ["a@b"]}), "use policy: one use"),
        (_http(allow=[]), "http.allow"),
        (_http(extra=1), "http: unknown"),
        ({"ssh_cert": {"principals": []}}, "ssh_cert.principals"),
        ({"ssh_cert": {"principals": ["a b"]}}, "ssh_cert.principals"),
        ({"ssh_cert": {"principals": ["a@b"], "validity": "2h"}}, "ssh_cert.validity"),
        (
            {"ssh_cert": {"principals": ["a@b"], "extensions": ["permit-anything"]}},
            "ssh_cert.extensions",
        ),
        (
            {"ssh_cert": {"principals": ["a@b"], "source_addresses": ["nowhere"]}},
            "ssh_cert.source_addresses",
        ),
    ],
)
def test_other_bad_policies_are_refused(data, start):
    # Arrange
    # Act
    message = _message(data)
    # Assert
    assert message.startswith(start)


def test_a_declared_use_makes_the_secret_use_only_by_default():
    # Arrange
    data = _http()
    # Act
    policy = parse_policy(data)
    # Assert
    assert (policy.releasable, policy.release) == (False, "never")


def test_without_a_policy_a_secret_is_released_as_before():
    # Arrange
    # Act
    policy = parse_policy(None)
    # Assert
    assert (policy.releasable, policy.describe()) == (True, "")


def test_the_description_names_the_host_and_every_rule():
    # Arrange
    data = _http(allow=["GET /zones/*", "PATCH /zones/*/dns_records/**"])
    # Act
    text = parse_policy(data).describe()
    # Assert
    assert text == (
        "HTTPS to https://api.example.org/v4 only: GET /zones/*, "
        "PATCH /zones/*/dns_records/**; the agent never receives the value"
    )


@pytest.mark.parametrize(
    "path,allowed",
    [
        ("/zones/z1", True),
        ("/zones/z1/dns_records/r1", True),
        ("/zones/z1/dns_records/r1/extra", True),
        ("/zones", False),
        ("/zones/z1/other", False),
        ("/zones//dns_records/r1", False),
    ],
)
def test_allow_rules_match_whole_segments(path, allowed):
    # Arrange
    use = parse_policy(
        _http(allow=["GET /zones/*", "GET /zones/*/dns_records/**"])
    ).http
    # Act
    hit = use.allows("GET", tuple(path[1:].split("/")))
    # Assert
    assert hit is allowed
