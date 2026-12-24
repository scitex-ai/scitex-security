#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_response.py

"""What of an upstream reply the agent gets back: the policy's response mode.

Looking for the credential in arbitrary bodies cannot be complete (it can be
compressed, encoded or transformed in endless ways), so the default returns
no body at all and anything more is declared, and shown to the operator:

``status`` (default)
    The status code and the allow-listed response headers. No body.
``json_fields``
    Only the listed fields of a JSON reply (``fields: [id, name, result.status]``,
    dotted paths into objects). Each must be a plain value (string, number,
    true/false, null); a missing field is left out; anything else, or a
    reply that is not JSON, is refused.
``body``
    The whole reply. The approval question says "the agent sees the full
    reply". Only for endpoints that cannot echo or return credentials.

In every mode, what would be returned is scanned (``_use_echo``) as a
backstop, after decoding HTML entities and character-code arrays and
dropping whitespace; a reply that contains compressed data anywhere (raw or
base64), or anything the scan finds, is refused as a whole. Nothing is
"redacted": a partial mark would tell the agent which guess was right.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Tuple

from ._common import SecretError
from ._use_echo import found

MODES = ("status", "json_fields", "body")
MAX_FIELDS = 32
_FIELD_RE = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")
#: Compressed data, raw or base64-encoded, anywhere in a reply.
COMPRESSED_ANYWHERE = (
    b"\x1f\x8b\x08",  # gzip
    b"\x28\xb5\x2f\xfd",  # zstd
    b"\xfd7zXZ\x00",  # xz
    b"PK\x03\x04",  # zip
    b"BZh91AY&SY",  # bzip2 block
    b"7z\xbc\xaf\x27\x1c",  # 7z
    b"H4sI",  # base64 of gzip
    b"KLUv",  # base64 of zstd
    b"/Td6WFo",  # base64 of xz
    b"UEsDB",  # base64 of zip
    b"QlpoOTFBWS",  # base64 of bzip2
)
_CHARCODES = re.compile(rb"\[\s*\d{1,3}(?:\s*,\s*\d{1,3}){7,}\s*\]")
_SPACE = re.compile(rb"\s+")


class Refused(SecretError):
    """The reply cannot be returned (nothing of it is)."""


@dataclass(frozen=True)
class ResponseMode:
    mode: str = "status"
    fields: Tuple[str, ...] = ()

    def describe(self) -> str:
        if self.mode == "status":
            return "the agent gets only the status code and a few headers"
        if self.mode == "json_fields":
            return f"the agent gets only the JSON fields {', '.join(self.fields)}"
        return "THE AGENT SEES THE FULL REPLY"


def parse_response(section: Any) -> ResponseMode:
    if section is None:
        return ResponseMode()
    if not isinstance(section, dict):
        raise SecretError(
            "http.response: expected a mapping (mode: status|json_fields|body)"
        )
    unknown = set(section) - {"mode", "fields"}
    if unknown:
        raise SecretError(
            f"http.response: unknown key(s): {', '.join(sorted(unknown))}"
        )
    mode = str(section.get("mode") or "status")
    if mode not in MODES:
        raise SecretError(f"http.response.mode: one of {', '.join(MODES)}")
    fields = tuple(str(f) for f in section.get("fields") or ())
    if mode == "json_fields":
        if not fields or len(fields) > MAX_FIELDS:
            raise SecretError(f"http.response.fields: list 1 to {MAX_FIELDS} fields")
        for f in fields:
            if not _FIELD_RE.fullmatch(f):
                raise SecretError(f"http.response.fields: bad field '{f}'")
    elif fields:
        raise SecretError("http.response.fields: only with mode json_fields")
    return ResponseMode(mode, fields)


def _views(data: bytes) -> Iterable[bytes]:
    """The reply as the agent could read it: as is, entities decoded,
    character-code arrays decoded, whitespace dropped."""
    yield data
    text = data.decode("utf-8", "replace")
    yield html.unescape(text).encode("utf-8", "replace")
    for m in _CHARCODES.finditer(data):
        codes = [int(n) for n in re.findall(rb"\d+", m.group(0))]
        if all(c < 256 for c in codes):
            yield bytes(codes)
    yield _SPACE.sub(b"", data)


def check_clean(data: bytes, forms) -> None:
    """Refuse ``data`` if it holds compressed data anywhere or the credential
    in any form the scan knows."""
    if any(marker in data for marker in COMPRESSED_ANYWHERE):
        raise Refused(
            "the reply contains compressed data, which cannot be checked; refused"
        )
    if any(found(view, forms) for view in _views(data)):
        raise Refused("the reply contained the credential; refused")


def _pick(doc: Any, path: str) -> "tuple[bool, Any]":
    for part in path.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return False, None
        doc = doc[part]
    return True, doc


def shape(mode: ResponseMode, body: bytes, forms) -> bytes:
    """The body the agent receives, or :class:`Refused`."""
    if mode.mode == "status":
        return b""
    if mode.mode == "body":
        check_clean(body, forms)
        return body
    try:
        doc = json.loads(body.decode("utf-8")) if body else {}
    except (UnicodeDecodeError, ValueError):
        raise Refused(
            "the reply is not JSON; this secret returns only JSON fields"
        ) from None
    out = {}
    for path in mode.fields:
        present, value = _pick(doc, path)
        if not present:
            continue
        if not (value is None or isinstance(value, (str, int, float, bool))):
            raise Refused(f"field '{path}' is not a plain value; refused")
        out[path] = value
    data = json.dumps(out, sort_keys=True).encode()
    check_clean(data, forms)  # the scan forms include JSON-escaped ones
    return data


def describe(mode: Optional[ResponseMode]) -> str:
    return (mode or ResponseMode()).describe()


__all__ = ["MODES", "Refused", "ResponseMode", "check_clean", "parse_response", "shape"]

# EOF
