#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_http_check.py

"""Checking what an agent asks the HTTP proxy to send, before anything is
decrypted or sent.

The path is brought to ONE canonical form, the allow-list is matched
against that form, and exactly that form is what the keeper sends. A path
that an upstream could read differently from the keeper is refused rather
than "cleaned":

* ``;`` (path parameters: servlet stacks drop them before resolving dots)
  and ``%25`` (an encoded ``%``: an upstream that decodes twice) anywhere;
* a segment that, decoded once, is ``.``, starts with ``..``, ends with
  ``.``, or holds ``/``, ``\\``, ``;``, ``%``, a control character, a space
  or any byte of 0x80 or above (overlong or other non-ASCII encodings);
* an empty segment anywhere but at the end.

The query is split into parameters; names must be plain, values may hold
no control characters, method-override names are refused, and a rule may
list the parameter names it allows (``GET /zones ?name,page``). Only the
NAMES are audited.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass
from typing import List, Mapping, Tuple

from ._common import SecretError
from ._use_policy import FORBIDDEN_REQUEST_HEADERS, METHODS, HttpUse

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
#: Request headers that change the method on many frameworks (refused).
METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-http-method", "x-method-override"}
)
#: The same names in a form or JSON body (Rails, Laravel, Symfony read them).
_BODY_OVERRIDE = re.compile(
    rb"""(?:^|[&;\s"'{,])(_method|x-http-method-override|x-http-method|x-method-override)\s*["']?\s*[=:]""",
    re.IGNORECASE,
)
#: Query parameter names that change the method on many frameworks.
FORBIDDEN_QUERY_NAMES = frozenset(
    {"_method", "x-http-method-override", "x-http-method", "x-method-override"}
)
#: Characters kept as they are in a canonical path segment.
SEGMENT_SAFE = "-._~!$&'()*+,=:@"
MAX_PATH = 2048
MAX_QUERY = 4096
MAX_HEADERS = 32
MAX_HEADER_VALUE = 4096

_PATH_CHARS = re.compile(r"[A-Za-z0-9._~!$&'()*+,=:@%/-]*")
_QUERY_CHARS = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*")
_PCT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_TOKEN_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}")
_QNAME_RE = re.compile(r"[A-Za-z0-9._\[\]-]{1,64}")


class Refused(SecretError):
    """The request breaks a rule (nothing was sent upstream)."""


@dataclass(frozen=True)
class Outgoing:
    """A checked request, before the credential is added."""

    method: str
    path: str  # canonical, relative to the upstream base, starts with /
    query: str
    query_names: Tuple[str, ...]
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    dropped: Tuple[str, ...]


# ------------------------------------------------------------------ path
def canonical_path(path) -> "tuple[str, Tuple[str, ...]]":
    """(canonical path, its segments) or :class:`Refused`."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise Refused("path: must start with a single / (no scheme, no host)")
    if len(path) > MAX_PATH or not _PATH_CHARS.fullmatch(path) or _PCT.search(path):
        raise Refused("path: only plain URL path characters are allowed (no ;)")
    if re.search("%25", path, re.IGNORECASE):
        raise Refused("path: an encoded % is not allowed")
    if path == "/":
        return "/", ()
    parts = path[1:].split("/")
    out = []
    for i, seg in enumerate(parts):
        if seg == "":
            if i == len(parts) - 1:
                out.append("")
                continue
            raise Refused("path: empty segment")
        plain = urllib.parse.unquote_to_bytes(seg)
        if any(b < 0x21 or b >= 0x7F for b in plain):
            raise Refused("path: no spaces, control or non-ASCII bytes")
        text = plain.decode("ascii")
        if any(c in text for c in "/\\;%"):
            raise Refused("path: no encoded '/', '\\', ';' or '%'")
        if text == "." or text.startswith("..") or text.endswith("."):
            raise Refused("path: no dot segments")
        out.append(urllib.parse.quote(text, safe=SEGMENT_SAFE))
    return "/" + "/".join(out), tuple(out)


# ----------------------------------------------------------------- query
def check_query(query) -> "tuple[str, Tuple[str, ...]]":
    """(query as sent, its parameter names) or :class:`Refused`."""
    query = query or ""
    if (
        not isinstance(query, str)
        or len(query) > MAX_QUERY
        or not _QUERY_CHARS.fullmatch(query)
        or _PCT.search(query)
    ):
        raise Refused("query: only plain URL query characters are allowed")
    names = []
    for pair in filter(None, re.split("[&;]", query)):
        raw_name, _, raw_value = pair.partition("=")
        name = urllib.parse.unquote_plus(raw_name)
        value = urllib.parse.unquote_to_bytes(raw_value.replace("+", " "))
        if not _QNAME_RE.fullmatch(name):
            raise Refused("query: a parameter name has characters a name cannot have")
        if name.lower() in FORBIDDEN_QUERY_NAMES:
            raise Refused("query: method-override parameters are not allowed")
        if any(b < 0x20 or b == 0x7F for b in value):
            raise Refused("query: no control characters in values")
        names.append(name)
    return query, tuple(sorted(set(names)))


# --------------------------------------------------------------- headers
def _header_pairs(headers) -> List[Tuple[str, str]]:
    if headers is None:
        return []
    pairs = list(headers.items()) if isinstance(headers, Mapping) else headers
    pairs = [tuple(p) for p in pairs]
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


def allowed_request_headers(use: HttpUse) -> frozenset:
    return (PASSED_REQUEST_HEADERS | set(use.pass_headers)) - (
        FORBIDDEN_REQUEST_HEADERS | {use.header_name.lower()}
    )


# --------------------------------------------------------------- request
def check_request(use: HttpUse, request: Mapping, max_request_bytes: int) -> Outgoing:
    """Validate what the agent asked for against the policy."""
    method = str(request.get("method") or "").upper()
    if method not in METHODS:
        raise Refused(f"method {method or '(none)'} is not supported")
    path, segments = canonical_path(request.get("path"))
    query, names = check_query(request.get("query"))
    if not use.allows(method, segments, names):
        raise Refused(f"{method} {path} is not on this secret's allow-list")
    allowed = allowed_request_headers(use)
    kept, dropped = [], []
    for name, value in _header_pairs(request.get("headers")):
        if name.lower() in METHOD_OVERRIDE_HEADERS:
            raise Refused("headers: method-override headers are not allowed")
        (kept if name.lower() in allowed else dropped).append((name, value))
    try:
        body = base64.b64decode(str(request.get("body_b64") or ""), validate=True)
    except ValueError:
        raise Refused("body_b64 is not base64") from None
    if len(body) > max_request_bytes:
        raise Refused(f"request body over {max_request_bytes} bytes")
    if _BODY_OVERRIDE.search(body):
        raise Refused("body: method-override fields (_method, ...) are not allowed")
    return Outgoing(
        method=method,
        path=path,
        query=query,
        query_names=names,
        headers=tuple(kept),
        body=body,
        dropped=tuple(sorted({n.lower() for n, _ in dropped})),
    )


__all__ = [
    "FORBIDDEN_REQUEST_HEADERS",
    "Outgoing",
    "Refused",
    "allowed_request_headers",
    "canonical_path",
    "check_query",
    "check_request",
]

# EOF
