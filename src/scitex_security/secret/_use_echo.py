#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_echo.py

"""Finding the credential in a response, so the keeper can remove it.

Defence in depth for the key-injecting proxy: the allow-list is the real
control (never allow an endpoint that reflects requests, returns or mints
credentials). The keeper still looks for the token in every response it
passes back, ignoring case, in these forms of the token and of the whole
credential header value:

* as is; URL-encoded (``%XX`` upper and lower case, ``quote`` with and
  without ``/`` kept, ``+`` for space, every byte encoded);
* JSON-escaped, ``\\uXXXX`` for every character, HTML entities (decimal,
  hex, ``html.escape``);
* hex; UTF-16 (both byte orders); base32;
* base64 and URL-safe base64 at all three alignments, so a token inside a
  larger encoded blob (for example a base64-encoded JSON dump of the
  request headers) is found too;
* any run of at least ``max(12, len/2)`` characters of the token, raw or
  hex, so half a token is removed as well; the token reversed.

What it cannot catch, stated plainly: a provider that hashes the token,
shows a few characters of it, encrypts or compresses it, or interleaves it
with other text. Compressed responses are therefore refused outright
(``_use_http``), and the allow-list must not include such endpoints.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import urllib.parse
from typing import Iterable, List, Tuple

MIN_SECRET = 8
MIN_RUN = 12
REDACTED = b"[REDACTED-BY-KEEPER]"


def _b64_inner(raw: bytes, urlsafe: bool) -> List[bytes]:
    """The base64 characters that depend only on ``raw``, for each of the
    three positions ``raw`` can start at inside a longer encoded blob."""
    enc = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    out = []
    for lead in range(3):
        text = enc(b"\0" * lead + raw + b"\0\0\0")
        start = 4 if lead else 0  # the first quantum mixes in the lead bytes
        whole = (lead + len(raw)) // 3 * 4  # quanta made only of known bytes
        out.append(text[start:whole])
    return out


def _forms_of(text: str) -> List[bytes]:
    raw = text.encode()
    forms = [
        raw,
        urllib.parse.quote(text, safe="").encode(),
        urllib.parse.quote(text).encode(),  # default safe="/"
        urllib.parse.quote_plus(text, safe="").encode(),
        "".join(f"%{b:02X}" for b in raw).encode(),
        json.dumps(text)[1:-1].encode(),
        json.dumps(text)[1:-1].replace("/", "\\/").encode(),
        "".join(f"\\u{ord(c):04x}" for c in text).encode(),
        "".join(f"&#{ord(c)};" for c in text).encode(),
        "".join(f"&#x{ord(c):x};" for c in text).encode(),
        html.escape(text).encode(),
        binascii.hexlify(raw),
        text.encode("utf-16-le"),
        text.encode("utf-16-be"),
        base64.b32encode(raw).rstrip(b"="),
    ]
    for urlsafe in (False, True):
        forms.extend(_b64_inner(raw, urlsafe))
    return forms


def _runs(text: str) -> List[bytes]:
    """Every run of ``max(MIN_RUN, len/2)`` characters, raw and hex."""
    size = max(MIN_RUN, (len(text) + 1) // 2)
    if size >= len(text):
        return []
    out = []
    for i in range(len(text) - size + 1):
        part = text[i : i + size].encode()
        out += [part, binascii.hexlify(part)]
    return out


def echo_forms(token: str, value: str) -> List[bytes]:
    """Lower-cased byte strings whose presence would hand the credential back."""
    forms = set()
    for text in {token, value}:
        forms.update(_forms_of(text))
    forms.update(_runs(token))
    forms.add(token[::-1].encode())  # reversed
    return sorted(
        {f.lower() for f in forms if len(f) >= MIN_SECRET}, key=len, reverse=True
    )


def _spans(data: bytes, forms: Iterable[bytes]) -> List[Tuple[int, int]]:
    low = data.lower()
    spans = []
    for form in forms:
        start = low.find(form)
        while start != -1:
            spans.append((start, start + len(form)))
            start = low.find(form, start + 1)
    spans.sort()
    merged: List[Tuple[int, int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def redact(data: bytes, forms: Iterable[bytes]) -> "tuple[bytes, int]":
    """``data`` with every found form replaced, and the number replaced."""
    spans = _spans(data, forms)
    if not spans:
        return data, 0
    out, last = [], 0
    for s, e in spans:
        out += [data[last:s], REDACTED]
        last = e
    out.append(data[last:])
    return b"".join(out), len(spans)


def found(data: bytes, forms: Iterable[bytes]) -> bool:
    return bool(_spans(data, forms))


__all__ = ["MIN_SECRET", "REDACTED", "echo_forms", "found", "redact"]

# EOF
