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
    data = _http(
        allow=["GET /zones/*", "PATCH /zones/*/dns_records/**"], allow_broad=True
    )
    # Act
    text = parse_policy(data).describe()
    # Assert
    assert text == (
        "BROAD (a ** rule reaches every path below it); "
        "HTTPS to https://api.example.org/v4 only: GET /zones/*, "
        "PATCH /zones/*/dns_records/**; the agent gets only the status code and a few "
        "headers; the agent never receives the value"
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
        _http(allow=["GET /zones/*", "GET /zones/*/dns_records/**"], allow_broad=True)
    ).http
    # Act
    hit = use.allows("GET", tuple(path[1:].split("/")))
    # Assert
    assert hit is allowed


@pytest.mark.parametrize(
    "host", ["0x7f.0.0.1", "127.1", "2130706433", "a.0x7f", "api.example.123"]
)
def test_numeric_looking_host_names_are_refused(host):
    # Arrange
    data = _http(upstream=f"https://{host}/v1")
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("http.upstream")


def test_a_broad_rule_needs_an_explicit_flag():
    # Arrange
    data = _http(allow=["POST /**"])
    # Act
    message = _message(data)
    # Assert
    assert "allow_broad" in message


@pytest.mark.parametrize(
    "header", ["Host", "Authorization", "Transfer-Encoding", "X-HTTP-Method-Override"]
)
def test_pass_headers_cannot_name_the_keepers_own_headers(header):
    # Arrange
    data = _http(pass_headers=[header])
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("http.pass_headers")


def test_a_bad_force_command_is_refused():
    # Arrange
    data = {"ssh_cert": {"principals": ["a@b"], "force_command": "ls\nrm -rf /"}}
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("ssh_cert.force_command")


@pytest.mark.parametrize(
    "section,shown",
    [
        (
            {"principals": ["a@b"]},
            ("ANY command", "each valid 2m", "works until it expires"),
        ),
        (
            {"principals": ["a@b"], "force_command": "uptime"},
            ("only the command 'uptime'", "each valid 2m", "works until it expires"),
        ),
    ],
)
def test_the_ssh_description_says_what_a_certificate_allows_and_what_revoke_does(
    section, shown
):
    # Arrange
    policy = parse_policy({"ssh_cert": section})
    # Act
    text = policy.describe()
    # Assert
    assert all(part in text for part in shown)


def test_extensions_with_a_forced_command_need_an_explicit_flag():
    # Arrange
    data = {
        "ssh_cert": {
            "principals": ["a@b"],
            "force_command": "uptime",
            "extensions": ["permit-port-forwarding"],
        }
    }
    # Act
    message = _message(data)
    # Assert
    assert "allow_extensions_with_command" in message


def test_the_question_lists_what_a_forced_command_certificate_also_allows():
    # Arrange
    policy = parse_policy(
        {
            "ssh_cert": {
                "principals": ["a@b"],
                "force_command": "uptime",
                "extensions": ["permit-port-forwarding", "permit-pty"],
                "allow_extensions_with_command": True,
            }
        }
    )
    # Act
    text = policy.describe()
    # Assert
    assert ("ALSO allows" in text, "port forwarding" in text, "a terminal" in text) == (
        True,
        True,
        True,
    )


@pytest.mark.parametrize(
    "response,shown",
    [
        (None, "only the status code"),
        (
            {"mode": "json_fields", "fields": ["id", "name"]},
            "only the JSON fields id, name",
        ),
        ({"mode": "body"}, "THE AGENT SEES THE FULL REPLY"),
    ],
)
def test_the_question_says_how_much_of_the_reply_the_agent_sees(response, shown):
    # Arrange
    data = _http()
    if response is not None:
        data["http"]["response"] = response
    # Act
    text = parse_policy(data).describe()
    # Assert
    assert shown in text


@pytest.mark.parametrize(
    "response",
    [
        {"mode": "everything"},
        {"mode": "json_fields"},
        {"mode": "json_fields", "fields": ["a b"]},
        {"mode": "body", "fields": ["id"]},
    ],
)
def test_bad_response_modes_are_refused(response):
    # Arrange
    data = _http(response=response)
    # Act
    message = _message(data)
    # Assert
    assert message.startswith("http.response")
