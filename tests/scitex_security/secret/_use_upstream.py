"""A REAL HTTPS upstream for the key-injecting proxy tests.

A certificate authority made with ``openssl`` for this test only, a server
certificate for ``localhost`` signed by it, and a threaded HTTPS server
with endpoints that misbehave the way a provider could: echo the request
headers, put the credential in a response header or an error page,
redirect to another host, send too much, send it slowly, compress it.
Every request it receives is recorded (path and headers), so a test can
prove what reached the upstream and what did not.

Imported by the test modules (not a conftest.py, like _grant_fixtures).
"""

from __future__ import annotations

import base64
import gzip
import http.server
import json
import shutil
import ssl
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

#: A dummy credential, long and printable like a provider token.
TOKEN = b"dummy-token-Zq7xW3vK9pL2mN8r"
TOKEN_TEXT = TOKEN.decode()


def _openssl(*args, cwd: Path) -> None:
    subprocess.run(
        ["openssl", *args], cwd=str(cwd), check=True, capture_output=True, timeout=60
    )


class TestCA:
    """A CA and server certificates under ``root``."""

    __test__ = False

    def __init__(self, root: Path, name: str = "test-ca"):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.key = root / f"{name}.key"
        self.pem = root / f"{name}.pem"
        _openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", self.key.name, "-out", self.pem.name, "-days", "2",
            "-subj", f"/CN={name}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            cwd=root,
        )  # fmt: skip

    def issue(self, stem: str, dns: str = "localhost") -> "tuple[Path, Path]":
        """(certificate, key) for a server named ``dns``."""
        key, csr, pem = (self.root / f"{stem}{s}" for s in (".key", ".csr", ".pem"))
        ext = self.root / f"{stem}.ext"
        ext.write_text(
            f"subjectAltName=DNS:{dns}\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            "subjectKeyIdentifier=hash\n"
        )
        _openssl(
            "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key.name, "-out", csr.name, "-subj", f"/CN={dns}",
            cwd=self.root,
        )  # fmt: skip
        _openssl(
            "x509", "-req", "-in", csr.name, "-CA", self.pem.name,
            "-CAkey", self.key.name, "-CAcreateserial", "-out", pem.name,
            "-days", "2", "-extfile", ext.name,
            cwd=self.root,
        )  # fmt: skip
        return pem, key


def _reflect(form: str, token: bytes, auth: str):
    """The credential reflected the ways a careless endpoint could."""
    import binascii

    if form == "hex":
        return binascii.hexlify(token)
    if form == "HEX":
        return binascii.hexlify(token).upper()
    if form == "b64json":  # base64 of a JSON dump: the token is not aligned
        return base64.b64encode(
            json.dumps({"headers": {"Authorization": auth}}).encode()
        )
    if form == "entities":
        return "".join(f"&#{c};" for c in token).encode()
    if form == "hexentities":
        return "".join(f"&#x{c:x};" for c in token).encode()
    if form == "uescape":
        return "".join(f"\\u{c:04x}" for c in token).encode()
    if form == "pctlower":
        return "".join(f"%{c:02x}" for c in token).encode()
    if form == "upper":
        return token.upper()
    if form == "half":
        return token[: len(token) // 2 + 2] + b"..."
    if form == "utf16":
        return token.decode().encode("utf-16-le")
    if form == "b32":
        return base64.b32encode(token)
    if form == "gzipfile":  # compressed, labelled as a file
        return gzip.compress(token), [("Content-Type", "application/gzip")]
    if form == "gziptext":  # compressed, labelled as text
        return gzip.compress(token), [("Content-Type", "text/plain")]
    if form == "ce-empty":  # an empty Content-Encoding
        return gzip.compress(token), [("Content-Encoding", "")]
    if form == "b64gzip":  # base64 of gzip, inside JSON
        return json.dumps(
            {"log": base64.b64encode(gzip.compress(auth.encode())).decode()}
        ).encode()
    if form == "gzipafterprefix":  # compressed, not at the start
        return b"LOG:" + gzip.compress(token)
    if form == "entities0":  # zero-padded HTML entities
        return "".join(f"&#{c:05d};" for c in token).encode()
    if form == "charcodes":  # a JSON array of character codes
        return json.dumps(list(token)).encode()
    if form == "gzipname":  # labelled compressed, body plain (no magic)
        return b"plain text, no credential", [("Content-Type", "application/gzip")]
    if form == "split3":  # cut in three pieces, each too short to match alone
        t = len(token) // 3
        parts = [token[:t], token[t : 2 * t], token[2 * t :]]
        return b"{}", [("Link", "<" + part.decode() + ">") for part in parts]
    if form == "split-link":  # the token cut over two headers
        h = len(token) // 2
        return b"{}", [
            ("Link", "<" + token[:h].decode() + ">"),
            ("Link", "<" + token[h:].decode() + ">"),
        ]
    return None


class Upstream:
    """A threaded HTTPS server on 127.0.0.1 with a recorded request log."""

    def __init__(self, cert: Path, key: Path, slow_s: float = 0.0):
        self.requests: list = []
        self.lock = threading.Lock()
        self.redirect_to = ""
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                return

            def _send(self, status, body=b"", headers=()):
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _handle(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size) if size else b""
                with outer.lock:
                    outer.requests.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": list(self.headers.items()),
                            "body": body,
                        }
                    )
                auth = self.headers.get("Authorization", "")
                path = urllib.parse.urlsplit(self.path).path
                tail = path.split("/api/v1", 1)[-1]
                if tail.startswith("/zones/"):
                    return self._send(
                        200,
                        json.dumps({"zone": tail.rsplit("/", 1)[-1]}).encode(),
                        [("Content-Type", "application/json")],
                    )
                if tail == "/echo/headers":  # a provider that reflects headers
                    return self._send(
                        200,
                        json.dumps(dict(self.headers.items())).encode(),
                        [("Content-Type", "application/json")],
                    )
                if tail == "/echo/header-back":  # the credential in headers
                    token = auth.split(" ", 1)[-1]
                    return self._send(
                        200,
                        b"{}",
                        [
                            ("X-Echo-Authorization", auth),
                            ("Location", f"https://localhost/next?token={token}"),
                            ("Set-Cookie", "session=s3cr3t-session-cookie; Secure"),
                            ("X-RateLimit-Remaining", "99"),
                        ],
                    )
                if tail == "/error":  # an error page that dumps the request
                    token = auth.split(" ", 1)[-1]
                    page = (
                        f"<h1>500</h1><pre>Authorization: {auth}\n"
                        f"token={urllib.parse.quote(token, safe='')}\n"
                        f"b64={base64.b64encode(token.encode()).decode()}</pre>"
                    ).encode()
                    return self._send(500, page, [("Content-Type", "text/html")])
                if tail == "/redirect":
                    return self._send(302, b"", [("Location", outer.redirect_to)])
                if tail == "/big":
                    return self._send(200, b"x" * (2 * 1024 * 1024))
                if tail == "/gzip":
                    return self._send(
                        200,
                        gzip.compress(auth.encode()),
                        [("Content-Encoding", "gzip")],
                    )
                if tail == "/slow":  # headers at once, then a trickle
                    self.send_response(200)
                    self.send_header("Content-Length", "1000")
                    self.end_headers()
                    try:
                        for _ in range(1000):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.2)
                    except OSError:
                        pass
                    return None
                if tail == "/hangup":  # promises 1000 bytes, sends 10, hangs up
                    self.send_response(200)
                    self.send_header("Content-Length", "1000")
                    self.end_headers()
                    self.wfile.write(b"x" * 10)
                    self.close_connection = True
                    return None
                if tail == "/slowclose":  # no length: the end is the hang-up
                    self.send_response(200)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        for _ in range(300):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.1)
                    except OSError:
                        pass
                    return None
                if tail == "/slowheaders":
                    time.sleep(30)
                    return self._send(200, b"late")
                if tail.startswith("/reflect/"):  # the token in other encodings
                    token = auth.split(" ", 1)[-1].encode()
                    reflected = _reflect(tail.rsplit("/", 1)[-1], token, auth)
                    if reflected is None:
                        return self._send(404, b"no such form")
                    if isinstance(reflected, tuple):  # (body, headers)
                        return self._send(200, *reflected)
                    return self._send(200, reflected)
                if tail == "/te-gzip":  # a transfer coding http.client ignores
                    body = gzip.compress(auth.encode())
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n"
                        b"Connection: close\r\n\r\n%x\r\n"
                        % len(body)
                        + body
                        + b"\r\n0\r\n\r\n"
                    )
                    self.close_connection = True
                    return None
                if tail == "/cookie":  # session state and a harmless header
                    return self._send(
                        200,
                        b"{}",
                        [
                            ("Set-Cookie", "session=dummy-session; Secure"),
                            ("X-RateLimit-Remaining", "99"),
                        ],
                    )
                if tail == "/post":
                    return self._send(
                        201,
                        json.dumps(
                            {"len": len(body), "type": self.headers.get("Content-Type")}
                        ).encode(),
                    )
                return self._send(404, b"not here")

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def seen(self) -> list:
        with self.lock:
            return list(self.requests)

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def upstreams(tmp_path):
    """(ca, good, evil, wrong_name): three HTTPS servers. ``good`` and
    ``evil`` have certificates for localhost from the test CA;
    ``wrong_name`` has one for another name, from the same CA."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    ca = TestCA(tmp_path / "ca")
    good = Upstream(*ca.issue("good"))
    evil = Upstream(*ca.issue("evil"))
    wrong = Upstream(*ca.issue("wrong", dns="not-this-host.invalid"))
    good.redirect_to = f"https://localhost:{evil.port}/steal"
    try:
        yield ca, good, evil, wrong
    finally:
        for s in (good, evil, wrong):
            s.stop()


def http_policy(port: int, **changes) -> dict:
    section = {
        "upstream": f"https://localhost:{port}/api/v1",
        "header": "Authorization: Bearer {secret}",
        "allow": [
            "GET /zones/*",
            "GET /echo/**",
            "GET /redirect",
            "GET /error",
            "GET /big",
            "GET /gzip",
            "GET /slow",
            "GET /slowheaders",
            "GET /slowclose",
            "GET /hangup",
            "POST /post",
            "GET /cookie",
            "GET /reflect/*",
        ],
        "allow_broad": True,
        # the tests look at bodies; the default would return none
        "response": {"mode": "body"},
    }
    section.update(changes)
    return {"http": section}


def contains_token(data) -> bool:
    """True when ``data`` (bytes, str or anything JSON-able) holds the
    token or one of its usual encodings."""
    if not isinstance(data, (bytes, str)):
        data = json.dumps(data)
    if isinstance(data, str):
        data = data.encode()
    forms = {
        TOKEN,
        urllib.parse.quote(TOKEN_TEXT, safe="").encode(),
        base64.b64encode(TOKEN),
        base64.b64encode(TOKEN).rstrip(b"="),
    }
    return any(f in data for f in forms)
