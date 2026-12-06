#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_http.py

"""The key-injecting HTTP proxy: one request, credential added by the keeper.

The agent names a secret, a method, a path (and optionally a query, a few
headers and a body). The keeper builds the request to the ONE upstream
fixed in the secret's use policy, adds the credential header, sends it over
verified TLS and returns the response without the credential. The agent
never receives the token.

How each way back to the token is closed:

==================================  ==========================================
the agent picks host or scheme      it cannot: only a path is taken; the
                                    origin comes from the policy (https only)
absolute-form, ``//host``, ``@``    the path must be ``/`` + plain segments;
                                    the connection goes to the policy's host
                                    whatever the path says
CR/LF or odd bytes (smuggling)      refused in paths, queries, header names
                                    and values; ``Host``, ``Content-Length``,
                                    ``Transfer-Encoding`` etc. are the
                                    keeper's own
paths outside the allow-list        refused before the secret is decrypted
DNS rebinding, internal targets     resolved ONCE; every address must be
                                    public (or listed in
                                    ``upstream_private_ok``); the connection
                                    is made to the checked address
TLS                                 certificate and host name verified; no
                                    fallback; TLS 1.2 or newer
redirects                           never followed; ``Location`` is returned
                                    with any echo removed
echoes (headers, error pages)       every copy of the token, of the full
                                    header value and of common encodings is
                                    replaced in passed headers and the body
compressed bodies                   ``Accept-Encoding: identity``; anything
                                    else is refused (it could not be checked)
reusable session state              ``Set-Cookie`` and other non-listed
                                    response headers are dropped
oversized or slow responses         byte limits both ways (refused, never cut:
                                    a cut could split an echo); one deadline
                                    for the whole exchange
==================================  ==========================================

What remains: the agent can do whatever the allowed paths permit while its
grant lives, and an upstream that transforms the token (hashes it, shows a
part of it) is not detected. Allow only paths that do not mint credentials.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Iterable, List, Mapping, Optional, Sequence, Tuple

from ._common import SecretError
from ._use_policy import HttpUse

#: Request headers an agent may set (lower case), besides ``pass_headers``.
PASSED_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "content-type",
        "user-agent",
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
        "idempotency-key",
        "x-request-id",
    }
)
#: Never from the agent, whatever the policy lists.
FORBIDDEN_REQUEST_HEADERS = frozenset(
    {
        "host",
        "authorization",
        "proxy-authorization",
        "cookie",
        "connection",
        "content-length",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "keep-alive",
        "expect",
        "accept-encoding",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
    }
)
#: Response headers passed back (lower case); prefixes end with ``-``.
PASSED_RESPONSE_HEADERS = frozenset(
    {
        "content-type",
        "content-language",
        "content-disposition",
        "cache-control",
        "date",
        "etag",
        "last-modified",
        "link",
        "location",
        "retry-after",
        "x-request-id",
    }
)
PASSED_RESPONSE_PREFIXES = ("x-ratelimit-", "ratelimit-")
MAX_PATH = 2048
MAX_QUERY = 4096
MAX_HEADERS = 32
MAX_HEADER_VALUE = 4096
MIN_SECRET = 8
REDACTED = b"[REDACTED-BY-KEEPER]"

_PATH_CHARS = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
_QUERY_CHARS = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*")
_PCT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_TOKEN_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}")

Resolver = Callable[..., Sequence]


@dataclass(frozen=True)
class Limits:
    max_request_bytes: int = 1024 * 1024
    max_response_bytes: int = 4 * 1024 * 1024
    timeout_s: float = 20.0
    private_ok: Tuple[str, ...] = ()  # CIDRs an upstream may resolve to anyway
    ca_file: Optional[str] = None  # trust only this CA bundle (else the system's)


@dataclass(frozen=True)
class Outgoing:
    """A checked request, before the credential is added."""

    method: str
    path: str  # relative to the upstream base, starts with /
    query: str
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    dropped: Tuple[str, ...]


class Refused(SecretError):
    """The request breaks a rule (nothing was sent upstream)."""


# ------------------------------------------------------------------ checks
def _check_path(path: str) -> Tuple[str, ...]:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise Refused("path: must start with a single / (no scheme, no host)")
    if len(path) > MAX_PATH or not _PATH_CHARS.fullmatch(path) or _PCT.search(path):
        raise Refused("path: only plain URL path characters are allowed")
    segments = tuple(path[1:].split("/"))
    for seg in segments:
        plain = urllib.parse.unquote(seg)
        if (
            plain in (".", "..")
            or any(c in plain for c in "/\\")
            or any(ord(c) < 32 or ord(c) == 127 for c in plain)
        ):
            raise Refused(
                "path: no dot segments and no encoded '/', '\\' or control characters"
            )
    return segments


def _check_query(query: str) -> str:
    query = query or ""
    if (
        not isinstance(query, str)
        or len(query) > MAX_QUERY
        or not _QUERY_CHARS.fullmatch(query)
        or _PCT.search(query)
    ):
        raise Refused("query: only plain URL query characters are allowed")
    return query


def _header_pairs(headers) -> List[Tuple[str, str]]:
    if headers is None:
        return []
    if isinstance(headers, Mapping):
        pairs = list(headers.items())
    else:
        pairs = [tuple(p) for p in headers]
    if len(pairs) > MAX_HEADERS:
        raise Refused(f"headers: at most {MAX_HEADERS}")
    out = []
    for pair in pairs:
        if len(pair) != 2:
            raise Refused("headers: give name/value pairs")
        name, value = str(pair[0]), str(pair[1])
        if not _TOKEN_RE.fullmatch(name):
            raise Refused("headers: a header name has characters a name cannot have")
        if len(value) > MAX_HEADER_VALUE or any(
            ord(c) < 32 or ord(c) > 126 for c in value.replace("\t", " ")
        ):
            raise Refused(
                f"headers: the value of {name} has control or non-ASCII characters"
            )
        out.append((name, value))
    return out


def check_request(use: HttpUse, request: Mapping, limits: Limits) -> Outgoing:
    """Validate what the agent asked for against the policy. Nothing is
    decrypted or sent before this has passed."""
    method = str(request.get("method") or "").upper()
    if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        raise Refused(f"method {method or '(none)'} is not supported")
    path = request.get("path")
    segments = _check_path(path)
    query = _check_query(request.get("query") or "")
    if not use.allows(method, segments):
        raise Refused(f"{method} {path} is not on this secret's allow-list")
    allowed = (PASSED_REQUEST_HEADERS | set(use.pass_headers)) - (
        FORBIDDEN_REQUEST_HEADERS | {use.header_name.lower()}
    )
    kept, dropped = [], []
    for name, value in _header_pairs(request.get("headers")):
        (kept if name.lower() in allowed else dropped).append((name, value))
    try:
        body = base64.b64decode(str(request.get("body_b64") or ""), validate=True)
    except ValueError:
        raise Refused("body_b64 is not base64") from None
    if len(body) > limits.max_request_bytes:
        raise Refused(f"request body over {limits.max_request_bytes} bytes")
    return Outgoing(
        method=method,
        path=path,
        query=query,
        headers=tuple(kept),
        body=body,
        dropped=tuple(sorted({n.lower() for n, _ in dropped})),
    )


# ----------------------------------------------------------------- secret
def token_of(secret: bytes) -> str:
    """The stored value as a header-safe token (one trailing newline is
    forgiven). Refused when it could break the header or be too short to
    be found in an echo."""
    value = secret
    if value.endswith(b"\r\n"):
        value = value[:-2]
    elif value.endswith(b"\n"):
        value = value[:-1]
    if len(value) < MIN_SECRET or any(b < 0x21 or b > 0x7E for b in value):
        raise SecretError(
            "the stored value cannot be used in a header (printable ASCII, "
            f"at least {MIN_SECRET} characters, no spaces)"
        )
    return value.decode("ascii")


def credential_value(use: HttpUse, token: str) -> str:
    b64 = base64.b64encode(token.encode()).decode()
    return use.header_template.replace("{secret_base64}", b64).replace(
        "{secret}", token
    )


def echo_forms(token: str, value: str) -> List[bytes]:
    """Byte strings whose presence in a response would hand the credential
    back: the token, the whole header value and their usual encodings."""
    forms = set()
    for text in {token, value}:
        raw = text.encode()
        forms.update(
            {
                raw,
                urllib.parse.quote(text, safe="").encode(),
                urllib.parse.quote_plus(text, safe="").encode(),
                json.dumps(text)[1:-1].encode(),
                json.dumps(text, ensure_ascii=False)[1:-1].replace("/", "\\/").encode(),
                base64.b64encode(raw),
                base64.b64encode(raw).rstrip(b"="),
                base64.urlsafe_b64encode(raw).rstrip(b"="),
            }
        )
    # Longest first, so a form that contains another is replaced whole.
    return sorted((f for f in forms if len(f) >= MIN_SECRET), key=len, reverse=True)


def redact(data: bytes, forms: Iterable[bytes]) -> "tuple[bytes, int]":
    hits = 0
    for form in forms:
        n = data.count(form)
        if n:
            hits += n
            data = data.replace(form, REDACTED)
    return data, hits


# ----------------------------------------------------------- resolve, pin
def _networks(cidrs: Iterable[str]):
    return [ipaddress.ip_network(c, strict=False) for c in cidrs]


def pin_address(
    host: str, port: int, private_ok: Iterable[str] = (), resolve: Resolver = None
) -> str:
    """Resolve ``host`` once and return the address to connect to.

    Refused when ANY address is not public (loopback, private, link-local,
    multicast, reserved...) unless it is inside ``private_ok``: an answer
    that mixes a public and an internal address is how rebinding starts.
    """
    resolve = resolve or socket.getaddrinfo
    try:
        infos = resolve(host, port, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise SecretError(f"cannot resolve {host}") from None
    allowed = _networks(private_ok)
    addrs = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global and not any(ip in net for net in allowed):
            raise SecretError(
                f"{host} resolves to a non-public address; refusing to send "
                "the credential there"
            )
        addrs.append(str(ip))
    if not addrs:
        raise SecretError(f"cannot resolve {host}")
    return addrs[0]


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to ``host`` at the already checked ``address``: no second DNS
    lookup, the certificate is verified for ``host``."""

    def __init__(self, host, port, address, context, timeout):
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address

    def connect(self):
        raw = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def tls_context(ca_file: Optional[str]) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file)  # cafile=None: system CAs
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# ---------------------------------------------------------------- forward
def _read_body(resp, limit: int, deadline: float) -> bytes:
    chunks, size = [], 0
    while True:
        if time.monotonic() > deadline:
            raise SecretError("the upstream was too slow")
        block = resp.read1(65536)
        if not block:
            return b"".join(chunks)
        size += len(block)
        if size > limit:
            raise SecretError(
                f"the upstream response is over {limit} bytes; refused (not cut)"
            )
        chunks.append(block)


def _response_headers(resp, forms) -> "tuple[list, int]":
    out, hits = [], 0
    for name, value in resp.getheaders():
        low = name.lower()
        if low in PASSED_RESPONSE_HEADERS or low.startswith(PASSED_RESPONSE_PREFIXES):
            clean, n = redact(value.encode("latin-1", "replace"), forms)
            hits += n
            out.append([name, clean.decode("latin-1")])
    return out, hits


def forward(
    use: HttpUse,
    outgoing: Outgoing,
    token: str,
    limits: Limits,
    resolve: Resolver = None,
) -> dict:
    """Send ``outgoing`` with the credential and return the cleaned answer:
    ``status``, ``reason``, ``headers``, ``body_b64``, ``redacted`` (echoes
    removed), ``bytes_out``, ``bytes_in``. Raises :class:`SecretError` for
    anything that prevents a clean answer; the message never holds the token.
    """
    value = credential_value(use, token)
    forms = echo_forms(token, value)
    address = pin_address(use.host, use.port, limits.private_ok, resolve)
    target = use.base + outgoing.path + (f"?{outgoing.query}" if outgoing.query else "")
    deadline = time.monotonic() + limits.timeout_s
    conn = _PinnedHTTPS(
        use.host,
        use.port,
        address,
        tls_context(limits.ca_file),
        timeout=min(10.0, limits.timeout_s),
    )

    def cut() -> None:  # one deadline for the whole exchange, headers included
        sock = conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    watchdog = threading.Timer(limits.timeout_s, cut)
    watchdog.daemon = True
    watchdog.start()
    try:
        try:
            conn.putrequest(outgoing.method, target, skip_accept_encoding=True)
            conn.putheader("Accept-Encoding", "identity")
            for name, header_value in outgoing.headers:
                conn.putheader(name, header_value)
            conn.putheader(use.header_name, value)
            if outgoing.body or outgoing.method in ("POST", "PUT", "PATCH"):
                conn.putheader("Content-Length", str(len(outgoing.body)))
            conn.endheaders(outgoing.body or None)
            resp = conn.getresponse()
            encoding = (resp.getheader("Content-Encoding") or "identity").lower()
            if encoding != "identity":
                raise SecretError(
                    "the upstream sent a compressed body, which the keeper "
                    "cannot check for the credential; refused"
                )
            body = _read_body(resp, limits.max_response_bytes, deadline)
            headers, hits_h = _response_headers(resp, forms)
            status, reason = resp.status, resp.reason
        except ssl.SSLCertVerificationError:
            raise SecretError(
                f"the certificate of {use.host} could not be verified; nothing was sent"
            ) from None
        except (OSError, http.client.HTTPException) as exc:
            late = time.monotonic() >= deadline
            raise SecretError(
                "the upstream was too slow"
                if late
                else f"the upstream request failed ({type(exc).__name__})"
            ) from None
    finally:
        watchdog.cancel()
        conn.close()
    body, hits_b = redact(body, forms)
    reason_clean, hits_r = redact(str(reason).encode("latin-1", "replace"), forms)
    return {
        "status": status,
        "reason": reason_clean.decode("latin-1"),
        "headers": headers,
        "body_b64": base64.b64encode(body).decode("ascii"),
        "redacted": hits_h + hits_b + hits_r,
        "dropped_headers": list(outgoing.dropped),
        "bytes_out": len(outgoing.body),
        "bytes_in": len(body),
    }


__all__ = [
    "Limits",
    "Outgoing",
    "Refused",
    "check_request",
    "credential_value",
    "echo_forms",
    "forward",
    "pin_address",
    "redact",
    "tls_context",
    "token_of",
]

# EOF
