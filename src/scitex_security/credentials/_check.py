#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_check.py

"""Login-only checks: does a stored credential still authenticate? Nothing is sent.

* IMAP: implicit TLS (certificate verified), ``LOGIN`` then ``LOGOUT``.
* SMTP: ``EHLO``, ``STARTTLS`` (or implicit TLS on 465), ``AUTH``, ``QUIT``.
  No ``MAIL FROM`` is ever issued.

The result is ``OK``, ``AUTH-FAIL`` or ``ERROR (<exception type>)``; the
value and the server's text are never returned or printed. Plain
(unencrypted) connections are allowed only to a loopback host, for tests.
"""

from __future__ import annotations

import imaplib
import ipaddress
import smtplib
import socket
import ssl
from dataclasses import dataclass

OK, AUTH_FAIL = "OK", "AUTH-FAIL"


@dataclass(frozen=True)
class CheckResult:
    protocol: str
    host: str
    user: str
    result: str

    def line(self) -> str:
        return f"{self.protocol} {self.user}@{self.host}: {self.result}"


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _plain_allowed(host: str, tls: bool) -> None:
    if not tls and not _is_loopback(host):
        raise ValueError("plain (non-TLS) checks are allowed only to a loopback host")


def check_imap(
    host: str,
    port: int,
    user: str,
    password: str,
    *,
    tls: bool = True,
    timeout: float = 20,
) -> CheckResult:
    """IMAP LOGIN + LOGOUT. Opens no mailbox and changes nothing."""
    _plain_allowed(host, tls)
    try:
        if tls:
            client = imaplib.IMAP4_SSL(
                host, port, ssl_context=ssl.create_default_context(), timeout=timeout
            )
        else:
            client = imaplib.IMAP4(host, port, timeout=timeout)
    except (OSError, imaplib.IMAP4.error) as exc:
        return CheckResult("imap", host, user, f"ERROR ({type(exc).__name__})")
    try:
        client.login(user, password)
        result = OK
    except imaplib.IMAP4.error:
        result = AUTH_FAIL
    except (OSError, socket.timeout) as exc:
        result = f"ERROR ({type(exc).__name__})"
    finally:
        try:
            client.logout()
        except (OSError, imaplib.IMAP4.error):
            pass
    return CheckResult("imap", host, user, result)


def check_smtp(
    host: str,
    port: int,
    user: str,
    password: str,
    *,
    tls: bool = True,
    timeout: float = 20,
) -> CheckResult:
    """SMTP AUTH + QUIT (STARTTLS on 587/25, implicit TLS on 465). Sends no mail."""
    _plain_allowed(host, tls)
    context = ssl.create_default_context()
    try:
        if tls and port == 465:
            client = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
        else:
            client = smtplib.SMTP(host, port, timeout=timeout)
        client.ehlo()
        if tls and port != 465:
            client.starttls(context=context)
            client.ehlo()
    except (OSError, smtplib.SMTPException) as exc:
        return CheckResult("smtp", host, user, f"ERROR ({type(exc).__name__})")
    try:
        client.login(user, password)
        result = OK
    except smtplib.SMTPAuthenticationError:
        result = AUTH_FAIL
    except (OSError, smtplib.SMTPException) as exc:
        result = f"ERROR ({type(exc).__name__})"
    finally:
        try:
            client.quit()
        except (OSError, smtplib.SMTPException):
            pass
    return CheckResult("smtp", host, user, result)


# EOF
