"""scitex_security.secret._use_echo and the coding refusals of _use_http.

An upstream endpoint that reflects the request could hand the credential
back in another encoding. Each form below is served by the REAL HTTPS test
upstream on the policy's host and passed through the REAL keeper engine:
the agent's answer must not let it rebuild the token, either because the
form was removed or because the response was refused. Unit checks cover
the encodings directly. Token values are never printed.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import html
import json
import urllib.parse

import pytest
from _grant_fixtures import CALLER, ge, refusal  # noqa: F401
from _use_fixtures import approve, body_of, keeper_engine, op, store
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

from scitex_security.secret import SecretError
from scitex_security.secret._use_echo import echo_forms, found

NAME = "tmp-api"
TEXT = TOKEN.decode()


def rebuildable(blob: bytes) -> bool:
    """Can an agent rebuild the token from ``blob``, decoding as it likes?"""
    candidates = [blob, blob.lower(), blob.upper()]
    for decode in (
        lambda b: binascii.unhexlify(b.strip()),
        gzip.decompress,
        lambda b: html.unescape(b.decode("latin-1")).encode(),
        lambda b: json.loads(b'"' + b + b'"').encode(),
        lambda b: urllib.parse.unquote_to_bytes(b),
        lambda b: b.decode("utf-16-le").encode(),
        lambda b: base64.b32decode(b),
    ):
        try:
            candidates.append(decode(blob))
        except Exception:
            pass
    for lead in range(4):  # base64 at any alignment
        try:
            candidates.append(
                base64.b64decode(blob[lead:] + b"==="[: (-len(blob[lead:])) % 4])
            )
        except Exception:
            pass
    half = TOKEN[: len(TOKEN) // 2 + 1].lower()
    return any(TOKEN.lower() in c.lower() or half in c.lower() for c in candidates)


@pytest.fixture
def reflecting(ge, upstreams):
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    policy = http_policy(good.port, allow=["GET /reflect/*", "GET /te-gzip"])
    store(ge, engine, NAME, TOKEN, policy)
    approve(engine, channel, NAME)
    return engine


@pytest.mark.parametrize(
    "form",
    [
        "hex", "HEX", "b64json", "entities", "hexentities", "uescape", "pctlower",
        "upper", "half", "utf16", "b32", "gzipfile", "gziptext", "ce-empty",
        "split-link", "split3", "b64gzip", "gzipafterprefix", "entities0",
        "charcodes",
    ],
)  # fmt: skip
def test_a_reflected_credential_never_reaches_the_agent(reflecting, form):
    # Arrange
    engine = reflecting
    # Act
    try:
        answer = op(engine, NAME, "http.forward", method="GET", path=f"/reflect/{form}")
    except SecretError:
        answer = None  # refused: nothing came back
    # Assert
    headers = (
        b"" if answer is None else "".join(v for _, v in answer["headers"]).encode()
    )
    assert answer is None or not (rebuildable(body_of(answer)) or rebuildable(headers))


def test_a_transfer_coding_other_than_chunked_is_refused(reflecting):
    # Arrange
    engine = reflecting
    # Act
    exc = refusal(op, engine, NAME, "http.forward", method="GET", path="/te-gzip")
    # Assert
    assert exc is not None and "transfer coding" in exc.message


@pytest.mark.parametrize(
    "form",
    [
        "gzipfile",
        "gziptext",
        "ce-empty",
        "split3",
        "b64gzip",
        "gzipafterprefix",
        "entities0",
        "charcodes",
        "gzipname",
        "hex",
        "upper",
        "half",
    ],
)
def test_unscannable_responses_are_refused_not_passed(reflecting, form):
    # Arrange
    engine = reflecting
    # Act
    exc = refusal(
        op, engine, NAME, "http.forward", method="GET", path=f"/reflect/{form}"
    )
    # Assert
    assert exc is not None


@pytest.mark.parametrize(
    "encode",
    [
        lambda t: binascii.hexlify(t.encode()),
        lambda t: binascii.hexlify(t.encode()).upper(),
        lambda t: "".join(f"&#{ord(c)};" for c in t).encode(),
        lambda t: "".join(f"&#x{ord(c):x};" for c in t).encode(),
        lambda t: "".join(f"\\u{ord(c):04x}" for c in t).encode(),
        lambda t: "".join(f"%{b:02x}" for b in t.encode()).encode(),
        lambda t: urllib.parse.quote(t).encode(),
        lambda t: t.upper().encode(),
        lambda t: base64.b64encode(b'"' + t.encode() + b'"'),
        lambda t: base64.b64encode(b"xx" + t.encode()),
        lambda t: base64.b64encode(
            json.dumps({"Authorization": "Bearer " + t}).encode()
        ),
        lambda t: t[: len(t) // 2 + 1].encode() + b"..",
        lambda t: t.encode("utf-16-le"),
        lambda t: t.encode("utf-16-be"),
        lambda t: base64.b32encode(t.encode()),
        lambda t: t[::-1].encode(),
    ],
)
def test_each_known_encoding_is_found_and_removed(encode):
    # Arrange
    token = "dummy-Tok+en/abc=XYZ0123456789"
    blob = b"<<" + encode(token) + b">>"
    # Act
    hit = found(blob, echo_forms(token, "Bearer " + token))
    # Assert
    assert hit is True


def test_ordinary_text_is_left_alone():
    # Arrange
    blob = b'{"zones": [{"id": "z1", "name": "example.org"}], "page": 1}'
    # Act
    hit = found(blob, echo_forms(TEXT, "Bearer " + TEXT))
    # Assert
    assert hit is False
