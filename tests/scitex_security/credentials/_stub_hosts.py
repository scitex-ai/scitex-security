"""A two-host fleet of temporary directories, run with real processes.

Each host is a directory used as ``$HOME``: a trust directory, a payload
directory and a small verifier. ``bin/sudo`` and ``bin/ssh`` are short
programs put first on ``PATH``: ``sudo`` runs the command as this user,
``ssh HOST CMD`` runs it in that host's directory. The rendered installer
script therefore runs for real, and nothing outside the temporary
directory is touched. Files in a host's directory make it misbehave:

* ``down``          ssh to the host fails
* ``refuse``        payload names its verifier refuses
* ``fail-mv``       N: the N-th ``sudo mv`` from now fails
* ``kill-mv``       N: the installer is killed at the N-th ``sudo mv``
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import shutil
from contextlib import contextmanager
from pathlib import Path

import pytest

from conftest import dummy_sign, encrypt, gpg

from scitex_security._rotate._settings import settings_from_mapping
from scitex_security.credentials import (
    add_ciphertext,
    approve_ciphertext,
    install_bundle,
    put_value,
    remove_payloads,
)

REF, OWNER, NAME = "ref@example.org.gpg", "owner@example.org.gpg", "backup-repo.gpg"

SUDO = r"""#!/bin/bash
[ "$1" = -n ] && shift
count() {
  [ -s "$1" ] || return 1
  n=$(cat "$1"); [ "$n" -gt 0 ] || return 1
  echo $((n - 1)) > "$1"; [ "$n" -eq 1 ]
}
if [ "$1" = mv ]; then
  count "$HOME/fail-mv" && exit 1
  count "$HOME/kill-mv" && { kill -9 "$PPID"; exit 1; }
fi
if [ "$1" = install ]; then
  args=(); while [ $# -gt 0 ]; do
    case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac
  done
  exec "${args[@]}"
fi
exec "$@"
"""

SSH = r"""#!/bin/bash
while [ "$1" = -o ]; do shift 2; done
host="$1"; shift
[ -e "$STUB_HOSTS/$host/down" ] && exit 255
HOME="$STUB_HOSTS/$host" exec bash -c "$*"
"""

VERIFIER = r"""
import hashlib, json, os, subprocess, sys
home = os.path.expanduser("~")
trust = os.path.join(home, "trust")
name, path = sys.argv[1:]
manifest = os.path.join(trust, "manifest.json")
signed = subprocess.run(
    ["gpgv", "--keyring", os.path.join(trust, "issuer.gpg"), manifest + ".sig", manifest],
    capture_output=True,
).returncode == 0
entry = json.load(open(manifest))["payloads"].get(name) or {}
digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
refuse = os.path.join(home, "refuse")
refused = os.path.exists(refuse) and name in open(refuse).read().split()
sys.exit(0 if signed and entry.get("ciphertext_sha256") == digest and not refused else 1)
"""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@contextmanager
def environ(**values):
    """Set (or with ``None`` remove) environment variables for the block."""
    before = {k: os.environ.get(k) for k in values}

    def put(items):
        for key, value in items.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    put(values)
    try:
        yield
    finally:
        put(before)


class StubFleet:
    """Hosts ``worker`` and ``ctl`` (the controller, listed last on purpose)."""

    def __init__(self, root: Path, keys):
        if not Path("/usr/bin/python3").exists():
            # The installer runs under it; the PR test matrix has it.
            pytest.skip("no /usr/bin/python3 in this environment")
        self.root, self.keys = root, keys
        self.bin = root / "bin"
        self.bin.mkdir()
        for name, text in (("sudo", SUDO), ("ssh", SSH)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        reference, owner = encrypt(keys, "host"), encrypt(keys, "host", b"owner\n")
        doc = {
            "schema_version": 1,
            "generation": "2026-11-27-old",
            "payloads": {
                REF: {"ciphertext_sha256": sha(reference), "kind": "email_value"},
                OWNER: {"ciphertext_sha256": sha(owner), "kind": "email_value"},
            },
        }
        manifest = (json.dumps(doc) + "\n").encode()
        sig = gpg(keys["base"] / "issuer", "--detach-sign", data=manifest)
        self.base = (manifest, sig)
        for host in ("ctl", "worker"):
            home = root / host
            (home / "trust").mkdir(parents=True)
            (home / "store").mkdir()
            (home / "store" / REF).write_bytes(reference)
            (home / "store" / OWNER).write_bytes(owner)
            (home / "trust" / "manifest.json").write_bytes(manifest)
            (home / "trust" / "manifest.json.sig").write_bytes(sig)
            shutil.copy(keys["base"] / "issuer.gpg", home / "trust" / "issuer.gpg")
            (home / "trust" / "config.json").write_text(
                json.dumps({"gpgv": shutil.which("gpgv")})
            )
            (home / "verifier.py").write_text(VERIFIER)
        self.section = {
            "controller": "ctl",
            "hosts": ["worker", "ctl"],
            "issuer_fingerprint": keys["issuer"],
            "github": {"dotfiles_repo": "owner/dotfiles"},
            "trust_dir": "~/trust",
            "payload_dir": "~/store",
            "runtime_dir": "~/runtime",
            "verifier": "~/verifier.py",
            "gpgv": shutil.which("gpgv"),
            "signing_home": str(keys["base"] / "issuer"),
            "reference_payload": REF,
            "override_dir": "~/overrides",
            "decision_log": "~/runtime/decisions.jsonl",
        }
        self.cfg = settings_from_mapping(self.section)

    @property
    def env(self) -> dict:
        """Environment in which the controller's processes run."""
        return {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(self.root / "ctl"),
            "STUB_HOSTS": str(self.root),
            "SCITEX_SECURITY_HOME": None,
        }

    def pair(self, host: str) -> tuple:
        """Installed ``(manifest, signature)`` of ``host``."""
        trust = self.root / host / "trust"
        return (
            (trust / "manifest.json").read_bytes(),
            (trust / "manifest.json.sig").read_bytes(),
        )

    def names(self, host: str) -> set:
        return set(json.loads(self.pair(host)[0])["payloads"])

    def bundles(self) -> list:
        """Kept bundle directories, oldest first."""
        return sorted(
            (p.parent for p in (self.root / "ctl/runtime").glob("*/bundle.json")),
            key=lambda p: p.name[-16:],
        )

    def decisions(self) -> list:
        log = self.root / "ctl/runtime/decisions.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()]

    def set(self, host: str, name: str, text: str) -> None:
        (self.root / host / name).write_text(text)

    def clear(self, host: str, name: str) -> None:
        (self.root / host / name).unlink()

    def _release(self, call, name, **kw):
        cipher = encrypt(self.keys, "host", b"new-value\n")
        path = self.root / f"in-{name}"
        path.write_bytes(cipher)
        kw.setdefault("sign", dummy_sign(self.keys))
        return call(
            self.cfg,
            name,
            path,
            sha(cipher),
            gnupghome=str(self.keys["base"] / "host"),
            **kw,
        )

    def add(self, name: str = NAME, **kw) -> int:
        """``credentials add`` with the word typed and the real installer."""
        kw.setdefault("confirm", lambda prompt: "install")
        return self._release(
            add_ciphertext, name, signer_available=lambda c: True, **kw
        )

    def approve(self, name: str = OWNER, **kw) -> int:
        return self._release(approve_ciphertext, name, yes=True, **kw)

    def put(self, name: str = OWNER, **kw) -> int:
        """``credentials put``, encrypting with the hosts' test key."""
        return put_value(
            self.cfg,
            name,
            "new-value",
            yes=True,
            encrypt=lambda cfg, plain, reference: encrypt(self.keys, "host", plain),
            gnupghome=str(self.keys["base"] / "host"),
            sign=dummy_sign(self.keys),
            **kw,
        )

    def remove(self, *names: str, **kw) -> int:
        sign = dummy_sign(self.keys)
        return remove_payloads(self.cfg, names, yes=True, sign=sign, **kw)

    def finish(self, bundle: "Path | None" = None, **kw) -> int:
        """``credentials install-bundle`` (default: the oldest kept bundle)."""
        kw.setdefault("confirm", lambda prompt: "install")
        kw.setdefault("signer_available", lambda c: True)
        return install_bundle(self.cfg, bundle or self.bundles()[0], **kw)

    def pairs(self) -> tuple:
        """Installed pairs of the controller and the worker."""
        return self.pair("ctl"), self.pair("worker")

    def edit_bundle(self, **changes) -> Path:
        """Change fields in the oldest kept ``bundle.json``; returns its directory."""
        folder = self.bundles()[0]
        doc = json.loads((folder / "bundle.json").read_text())
        (folder / "bundle.json").write_text(json.dumps(dict(doc, **changes)))
        return folder


def day(hour: int) -> _dt.datetime:
    """That hour of one fixed day."""
    return _dt.datetime(2026, 12, 25, hour, tzinfo=_dt.timezone.utc)
