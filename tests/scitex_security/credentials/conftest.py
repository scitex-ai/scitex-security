"""Fixtures for credentials tests: throwaway GPG keys, temp manifests, fake mail servers.

Real gpg in temporary homedirs; the production issuer key is never used.
The IMAP/SMTP servers are small loopback servers speaking just enough of
each protocol for a login check, and record every command they receive.
"""

from __future__ import annotations

import base64
import json
import shutil
import socketserver
import subprocess
import threading
from pathlib import Path

import pytest

ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}
GOOD_PASSWORD = "correct-horse-battery-staple"


def gpg(home: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", *args],
        input=data,
        capture_output=True,
        env=dict(ENV, HOME=str(home)),
        check=True,
    ).stdout


def new_key(home: Path, uid: str) -> str:
    home.mkdir(mode=0o700)
    gpg(home, "--passphrase", "", "--quick-gen-key", uid, "ed25519", "sign", "never")
    out = gpg(home, "--with-colons", "--list-secret-keys").decode()
    fpr = [line.split(":")[9] for line in out.splitlines() if line.startswith("fpr")][0]
    gpg(home, "--passphrase", "", "--quick-add-key", fpr, "cv25519", "encr", "never")
    return fpr


@pytest.fixture
def keys(tmp_path_factory):
    """Throwaway issuer, host and other keys in a fresh temporary homedir per test.

    Skipped, with that reason, where gpg or the system Python does not exist
    (e.g. a minimal release container); the PR test matrix has both and runs them.
    """
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed in this environment")
    if not Path("/usr/bin/python3").exists():
        pytest.skip("no /usr/bin/python3 here; the installer runs under it")
    base = tmp_path_factory.mktemp("gpg")
    issuer = new_key(base / "issuer", "Dummy Issuer <issuer@example.org>")
    host = new_key(base / "host", "Dummy Host <host@example.org>")
    other = new_key(base / "other", "Dummy Other <other@example.org>")
    (base / "issuer.gpg").write_bytes(gpg(base / "issuer", "--export", issuer))
    try:
        yield {"base": base, "issuer": issuer, "host": host, "other": other}
    finally:
        # Each homedir starts its own gpg-agent; do not leave them running.
        for who in ("issuer", "host", "other"):
            subprocess.run(
                ["gpgconf", "--homedir", str(base / who), "--kill", "gpg-agent"],
                capture_output=True,
                check=False,
            )


def encrypt(keys, who: str, value: bytes = b"dummy-mailbox-value\n") -> bytes:
    return gpg(
        keys["base"] / who,
        "--trust-model",
        "always",
        "--recipient",
        keys[who],
        "--encrypt",
        data=value,
    )


def install_manifest(trust: Path, keys, manifest: bytes) -> None:
    """Put ``manifest`` and its signature by the throwaway issuer into ``trust``."""
    (trust / "manifest.json").write_bytes(manifest)
    (trust / "manifest.json.sig").write_bytes(
        gpg(keys["base"] / "issuer", "--detach-sign", data=manifest)
    )


@pytest.fixture
def manifest_doc():
    return {
        "schema_version": 1,
        "generation": "2026-11-27-old",
        "payloads": {
            "ref@example.org.gpg": {
                "ciphertext_sha256": "a" * 64,
                "kind": "email_value",
                "variable": "PW_REF",
            },
            "owner@example.org.gpg": {
                "ciphertext_sha256": "b" * 64,
                "kind": "email_value",
                "variable": "PW_OWNER",
            },
            "bash-config-0123456789abcdef01234567.gpg": {
                "ciphertext_sha256": "c" * 64,
                "kind": "shell_config",
                "source": "x.src",
            },
        },
    }


@pytest.fixture
def fleet(tmp_path, keys, manifest_doc):
    """A one-host fleet in tmp_path: trust dir, payload dir, settings."""
    from scitex_security._rotate._settings import settings_from_mapping

    trust, store, runtime = tmp_path / "trust", tmp_path / "store", tmp_path / "runtime"
    for d in (trust, store, runtime):
        d.mkdir()
    reference = encrypt(keys, "host", b"reference-value\n")
    (store / "ref@example.org.gpg").write_bytes(reference)
    import hashlib

    manifest_doc["payloads"]["ref@example.org.gpg"]["ciphertext_sha256"] = (
        hashlib.sha256(reference).hexdigest()
    )
    install_manifest(trust, keys, json.dumps(manifest_doc).encode())
    (trust / "issuer.gpg").write_bytes((keys["base"] / "issuer.gpg").read_bytes())
    cfg = settings_from_mapping(
        {
            "controller": "ctl",
            "hosts": ["ctl"],
            "issuer_fingerprint": keys["issuer"],
            "github": {"dotfiles_repo": "owner/dotfiles"},
            "trust_dir": str(trust),
            "payload_dir": str(store),
            "runtime_dir": str(runtime),
            "reference_payload": "ref@example.org.gpg",
            "decision_log": str(runtime / "decisions.jsonl"),
        }
    )
    return {"cfg": cfg, "trust": trust, "store": store, "runtime": runtime}


@pytest.fixture
def hosts(tmp_path, keys):
    """The two-host fleet of ``_stub_hosts``, with its environment set."""
    from _stub_hosts import StubFleet, environ

    fleet = StubFleet(tmp_path, keys)
    with environ(**fleet.env):
        yield fleet


@pytest.fixture
def worker_missed_it(hosts):
    """The worker was down during the add and is back now."""
    from _stub_hosts import day

    hosts.set("worker", "down", "")
    hosts.add(now=day(9))
    hosts.clear("worker", "down")
    return hosts


def dummy_sign(keys):
    """A signer with the same contract as _rotate._crypto.sign, using the dummy issuer."""

    def sign(cfg, work, manifest):
        (work / "manifest.json").write_bytes(manifest)
        sig = gpg(
            keys["base"] / "issuer",
            "--local-user",
            keys["issuer"],
            "--detach-sign",
            "--output",
            "-",
            str(work / "manifest.json"),
        )
        (work / "manifest.json.sig").write_bytes(sig)
        return sig

    return sign


class RecordingInstall:
    """Stands in for the ssh fleet install; records the bundle it was given."""

    def __init__(self, result="PASS"):
        self.calls = []
        self.result = result

    def __call__(self, cfg, work, bundle_name, files):
        self.calls.append({"work": work, "files": list(files)})
        return {h: self.result for h in cfg.hosts}


# --- fake mail servers -------------------------------------------------------


class _Imap(socketserver.StreamRequestHandler):
    def handle(self):
        log = self.server.log
        self.wfile.write(b"* OK fake IMAP ready\r\n")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode().rstrip("\r\n")
            tag, _, rest = text.partition(" ")
            verb = rest.split(" ", 1)[0].upper()
            log.append(verb)
            if verb == "CAPABILITY":
                self.wfile.write(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
                self.wfile.write(f"{tag} OK done\r\n".encode())
            elif verb == "LOGIN":
                pw = rest.split(" ", 2)[2].strip('"')
                ok = pw == GOOD_PASSWORD
                self.wfile.write(f"{tag} {'OK' if ok else 'NO'} login\r\n".encode())
            elif verb == "LOGOUT":
                self.wfile.write(b"* BYE\r\n")
                self.wfile.write(f"{tag} OK bye\r\n".encode())
                return
            else:
                self.wfile.write(f"{tag} BAD unexpected\r\n".encode())


class _Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        log = self.server.log
        self.wfile.write(b"220 fake SMTP\r\n")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode().rstrip("\r\n")
            verb = text.split(" ", 1)[0].upper()
            log.append(verb)
            if verb in ("EHLO", "HELO"):
                self.wfile.write(b"250-fake\r\n250 AUTH PLAIN LOGIN\r\n")
            elif verb == "AUTH":
                parts = text.split(" ")
                creds = (
                    base64.b64decode(parts[2]).split(b"\0") if len(parts) > 2 else []
                )
                ok = len(creds) == 3 and creds[2].decode() == GOOD_PASSWORD
                self.wfile.write(b"235 ok\r\n" if ok else b"535 bad credentials\r\n")
            elif verb == "QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"502 not here\r\n")


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _serve(handler):
    server = _Server(("127.0.0.1", 0), handler)
    server.log = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def imap_server():
    server = _serve(_Imap)
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def smtp_server():
    server = _serve(_Smtp)
    yield server
    server.shutdown()
    server.server_close()
