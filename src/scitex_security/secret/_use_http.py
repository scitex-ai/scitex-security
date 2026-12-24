#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_http.py

"""The key-injecting HTTP proxy: one request, credential added by the keeper.

The agent names a secret, a method, a path (and optionally a query, a few
headers and a body). The keeper checks it (``_use_http_check``), builds the
request to the ONE upstream fixed in the secret's use policy, adds the
credential header, sends it over verified TLS and returns the response
without the credential. The agent never receives the token.

==================================  ==========================================
the agent picks host or scheme      it cannot: only a path is taken; the
                                    origin comes from the policy (https only)
paths read differently upstream     one canonical form is matched and sent;
                                    ``;``, ``%25``, dot segments, non-ASCII
                                    and encoded separators are refused
CR/LF or odd bytes (smuggling)      refused in paths, queries, header names
                                    and values; framing headers are the
                                    keeper's own
DNS rebinding, internal targets     resolved ONCE, within the deadline; every
                                    address must be public (and not NAT64,
                                    6to4, Teredo, IPv4-compatible or
                                    site-local) unless in
                                    ``upstream_private_ok``; only checked
                                    addresses are tried, the next one only
                                    while no connection came up
TLS                                 certificate and host name verified; no
                                    fallback; TLS 1.2 or newer
redirects                           never followed
compressed or encoded transfers     ``Accept-Encoding: identity``; any other
                                    content or transfer coding, a compressed
                                    content type or a body that starts like a
                                    compressed file is refused (it could not
                                    be checked)
echoes                              ``_use_echo`` removes the token in many
                                    encodings from the body and the passed
                                    headers; a token split across headers is
                                    refused
reusable session state              ``Set-Cookie`` and other non-listed
                                    response headers are dropped
oversized or slow responses         byte limits both ways (refused, never
                                    cut); one deadline for the whole exchange
==================================  ==========================================

What remains: the agent can do whatever the allowed paths permit while its
grant lives, and an upstream that transforms the token (hashes it, shows a
part of it, encrypts it) is not detected. Never allow paths that reflect
requests or return or mint credentials.
"""

from __future__ import annotations

import base64
import http
import http.client
import ipaddress
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence, Tuple

from ._common import SecretError
from ._use_echo import MIN_SECRET, echo_forms, found
from ._use_http_check import Outgoing, Refused, check_request  # noqa: F401
from ._use_policy import HttpUse
from ._use_response import shape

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
#: Content types that are compressed containers; refused.
COMPRESSED_TYPES = (
    "application/gzip",
    "application/x-gzip",
    "application/zip",
    "application/x-zip-compressed",
    "application/zstd",
    "application/x-bzip2",
    "application/x-xz",
    "application/x-7z-compressed",
    "application/x-compress",
    "application/x-brotli",
    "application/brotli",
)
#: How compressed formats start.
COMPRESSED_MAGIC = (
    b"\x1f\x8b",  # gzip
    b"\x78\x01",
    b"\x78\x5e",
    b"\x78\x9c",
    b"\x78\xda",  # zlib
    b"BZh",  # bzip2
    b"\xfd7zXZ\x00",  # xz
    b"\x28\xb5\x2f\xfd",  # zstd
    b"PK\x03\x04",  # zip
    b"7z\xbc\xaf\x27\x1c",  # 7z
)
#: Addresses that look global but reach internal ones (refused unless listed).
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "64:ff9b::/96",  # NAT64, well-known prefix
        "64:ff9b:1::/48",  # NAT64, local-use prefix
        "::/96",  # IPv4-compatible
        "fec0::/10",  # site-local (deprecated)
        "2001::/32",  # Teredo
        "2002::/16",  # 6to4
        "::ffff:0:0:0/96",  # IPv4-translated (SIIT)
    )
)

Resolver = Callable[..., Sequence]


@dataclass(frozen=True)
class Limits:
    max_request_bytes: int = 1024 * 1024
    max_response_bytes: int = 4 * 1024 * 1024
    timeout_s: float = 20.0
    private_ok: Tuple[str, ...] = ()  # CIDRs an upstream may resolve to anyway
    ca_file: Optional[str] = None  # trust only this CA bundle (else the system's)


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


# ----------------------------------------------------------- resolve, pin
def _internal(ip) -> bool:
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (
        not ip.is_global
        or ip.is_multicast
        or any(ip in net for net in INTERNAL_NETWORKS)
    )


def _resolve_within(resolve, host: str, port: int, seconds: float):
    box: dict = {}

    def run() -> None:
        try:
            box["infos"] = resolve(host, port, 0, socket.SOCK_STREAM)
        except Exception as exc:  # any failure means: not resolved
            box["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(max(0.0, seconds))
    if worker.is_alive():
        raise SecretError(f"resolving {host} took too long")
    if "error" in box:
        raise SecretError(f"cannot resolve {host}")
    return box["infos"]


def pin_addresses(
    host: str,
    port: int,
    private_ok: Iterable[str] = (),
    resolve: Resolver = None,
    timeout: float = 10.0,
) -> Tuple[str, ...]:
    """Resolve ``host`` once, within ``timeout`` seconds, and return the
    addresses to connect to, in the resolver's order. Refused when ANY address is internal (loopback,
    private, link-local, reserved, or a global-looking prefix that maps to
    one) unless it is inside ``private_ok``."""
    infos = _resolve_within(resolve or socket.getaddrinfo, host, port, timeout)
    allowed = [ipaddress.ip_network(c, strict=False) for c in private_ok]
    addrs = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if _internal(ip) and not any(ip in net for net in allowed):
            raise SecretError(
                f"{host} resolves to a non-public address; refusing to send "
                "the credential there"
            )
        if str(ip) not in addrs:
            addrs.append(str(ip))
    if not addrs:
        raise SecretError(f"cannot resolve {host}")
    return tuple(addrs)


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to ``host`` at one of the already checked ``addresses``: no
    second DNS lookup, the certificate is verified for ``host``.

    The next address is tried only when no TCP connection came up. Once one
    is up there is no other try: a failing certificate ends the request."""

    def __init__(self, host, port, addresses, context, timeout):
        super().__init__(host, port, timeout=timeout, context=context)
        self._addresses = addresses

    def _reach(self) -> socket.socket:
        """A TCP connection to the first address that answers. All tries
        together take at most ``timeout``; a silent one gets its share."""
        end = time.monotonic() + self.timeout
        failure: OSError = TimeoutError("no address answered in time")
        for tried, address in enumerate(self._addresses):
            share = (end - time.monotonic()) / (len(self._addresses) - tried)
            if share <= 0:
                break
            try:
                raw = socket.create_connection((address, self.port), share)
            except OSError as exc:
                failure = exc
                continue
            raw.settimeout(self.timeout)
            return raw
        raise failure

    def connect(self):
        raw = self._reach()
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
def _check_codings(resp) -> None:
    """Refuse anything but a plain body the keeper can read and scan."""
    transfer = resp.getheader("Transfer-Encoding")
    if transfer is not None and transfer.strip().lower() != "chunked":
        raise SecretError("the upstream used a transfer coding the keeper refuses")
    coding = resp.getheader("Content-Encoding")
    if coding is not None and coding.strip().lower() != "identity":
        raise SecretError(
            "the upstream sent an encoded body, which the keeper cannot check "
            "for the credential; refused"
        )
    ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
    if ctype in COMPRESSED_TYPES:
        raise SecretError("the upstream sent a compressed file; refused")


def _read_body(resp, limit: int, deadline: float) -> bytes:
    chunks, size = [], 0
    while True:
        if time.monotonic() > deadline:
            raise SecretError("the upstream was too slow")
        block = resp.read1(65536)
        if not block:
            # The deadline watchdog ends the read as an ordinary end of file,
            # and read1 does not complain about missing bytes: without these
            # two checks a partial body would pass for the whole one.
            if time.monotonic() >= deadline:
                raise SecretError("the upstream was too slow")
            if resp.length:
                raise SecretError(
                    "the upstream connection ended before the whole response arrived"
                )
            return b"".join(chunks)
        size += len(block)
        if size > limit:
            raise SecretError(
                f"the upstream response is over {limit} bytes; refused (not cut)"
            )
        chunks.append(block)


def _response_headers(resp, forms) -> list:
    """The allow-listed headers; the whole reply is refused if they hold the
    credential, alone or joined (nothing is redacted)."""
    out = []
    for name, value in resp.getheaders():
        low = name.lower()
        if low in PASSED_RESPONSE_HEADERS or low.startswith(PASSED_RESPONSE_PREFIXES):
            out.append([name, value])
    # One scan over the passed values joined in order covers each header and
    # a token cut into pieces across several; any hit refuses the reply.
    joined = "".join(v for _, v in out).encode("latin-1", "replace")
    stripped = "".join(v.strip("<> \t\"'") for _, v in out).encode("latin-1", "replace")
    if found(joined, forms) or found(stripped, forms):
        raise SecretError("the credential was split across response headers; refused")
    return out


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
    One deadline covers resolving, connecting and reading.
    """
    deadline = time.monotonic() + limits.timeout_s
    value = credential_value(use, token)
    forms = echo_forms(token, value)
    addresses = pin_addresses(
        use.host, use.port, limits.private_ok, resolve, timeout=limits.timeout_s
    )
    left = max(0.1, deadline - time.monotonic())
    target = use.base + outgoing.path + (f"?{outgoing.query}" if outgoing.query else "")
    conn = _PinnedHTTPS(
        use.host,
        use.port,
        addresses,
        tls_context(limits.ca_file),
        timeout=min(10.0, left),
    )

    def cut() -> None:  # one deadline for the whole exchange, headers included
        sock = conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    watchdog = threading.Timer(left, cut)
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
            _check_codings(resp)
            body = _read_body(resp, limits.max_response_bytes, deadline)
            if body.startswith(COMPRESSED_MAGIC):
                raise SecretError("the upstream sent a compressed body; refused")
            headers = _response_headers(resp, forms)
            status = resp.status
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
    upstream_bytes = len(body)
    body = shape(use.response, body, forms)  # the policy's response mode
    try:
        reason = http.HTTPStatus(status).phrase  # never the upstream's own text
    except ValueError:
        reason = ""
    return {
        "status": status,
        "reason": reason,
        "headers": headers,
        "body_b64": base64.b64encode(body).decode("ascii"),
        "response_mode": use.response.mode,
        "dropped_headers": list(outgoing.dropped),
        "bytes_out": len(outgoing.body),
        "bytes_in": upstream_bytes,
    }


__all__ = [
    "Limits",
    "Outgoing",
    "Refused",
    "check_request",
    "credential_value",
    "echo_forms",
    "forward",
    "pin_addresses",
    "tls_context",
    "token_of",
]

# EOF
