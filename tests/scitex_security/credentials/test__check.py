"""credentials check: IMAP LOGIN/LOGOUT and SMTP AUTH/QUIT against loopback fake servers."""

from __future__ import annotations

import pytest
from conftest import GOOD_PASSWORD

from scitex_security.credentials import AUTH_FAIL, OK, check_imap, check_smtp


def _port(server):
    return server.server_address[1]


def test_imap_good_password_is_ok(imap_server):
    # Arrange
    port = _port(imap_server)
    # Act
    result = check_imap("127.0.0.1", port, "u@example.org", GOOD_PASSWORD, tls=False)
    # Assert
    assert result.result == OK


def test_imap_wrong_password_is_auth_fail(imap_server):
    # Arrange
    port = _port(imap_server)
    # Act
    result = check_imap("127.0.0.1", port, "u@example.org", "wrong-password", tls=False)
    # Assert
    assert result.result == AUTH_FAIL


def test_imap_check_only_logs_in_and_out(imap_server):
    # Arrange
    port = _port(imap_server)
    # Act
    check_imap("127.0.0.1", port, "u@example.org", GOOD_PASSWORD, tls=False)
    # Assert
    assert set(imap_server.log) <= {"CAPABILITY", "LOGIN", "LOGOUT"}


def test_smtp_good_password_is_ok(smtp_server):
    # Arrange
    port = _port(smtp_server)
    # Act
    result = check_smtp("127.0.0.1", port, "u@example.org", GOOD_PASSWORD, tls=False)
    # Assert
    assert result.result == OK


def test_smtp_wrong_password_is_auth_fail(smtp_server):
    # Arrange
    port = _port(smtp_server)
    # Act
    result = check_smtp("127.0.0.1", port, "u@example.org", "wrong-password", tls=False)
    # Assert
    assert result.result == AUTH_FAIL


def test_smtp_check_never_starts_a_message(smtp_server):
    # Arrange
    port = _port(smtp_server)
    # Act
    check_smtp("127.0.0.1", port, "u@example.org", GOOD_PASSWORD, tls=False)
    # Assert
    assert not {"MAIL", "RCPT", "DATA"} & set(smtp_server.log)


def test_result_line_never_contains_the_password(imap_server):
    # Arrange
    port = _port(imap_server)
    # Act
    line = check_imap(
        "127.0.0.1", port, "u@example.org", GOOD_PASSWORD, tls=False
    ).line()
    # Assert
    assert GOOD_PASSWORD not in line


def test_unreachable_server_is_an_error_not_auth_fail():
    # Arrange
    port = 1
    # Act
    result = check_imap("127.0.0.1", port, "u@example.org", "x", tls=False, timeout=2)
    # Assert
    assert result.result.startswith("ERROR")


@pytest.mark.parametrize("check", [check_imap, check_smtp], ids=["imap", "smtp"])
def test_plain_connections_are_refused_to_non_loopback_hosts(check):
    # Arrange
    call = lambda: check("mail.example.org", 143, "u", "p", tls=False)  # noqa: E731
    # Act
    expected = ValueError
    # Assert
    with pytest.raises(expected):
        call()
