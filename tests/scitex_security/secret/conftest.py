"""Fixtures for the password-store tests: REAL gpg, throwaway keys, temp stores.

Hermetic by construction. Every test gets its own HOME, PW_DIR, PW_REPO and
TMPDIR under tmp_path, and a GNUPGHOME holding keys generated here without
a passphrase. PW_DIR and PW_REPO are ALWAYS set explicitly: the real store
and the real dotfiles are never read, listed or written (an explicit PW_DIR
is exclusive by contract). Every secret is a dummy value.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[3] / "src"
CLEAN_ENV_DROP = (
    "PW_DIR",
    "PW_REPO",
    "PW_GPG",
    "GNUPGHOME",
    "SCITEX_SECURITY_SECRET_FALLBACK_STORES",
    "SCITEX_SECURITY_SECRET_FALLBACK_REPOS",
    "SCITEX_SECURITY_CONFIG",
    "BASH_ENV",
    "ENV",
)


def _gpg(home: Path, *args: str) -> str:
    return subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", *args],
        capture_output=True,
        check=True,
        stdin=subprocess.DEVNULL,
    ).stdout.decode()


def _new_key(home: Path, uid: str) -> tuple[str, str]:
    """Generate an ed25519/cv25519 key; return (primary fpr, encryption subkey fpr)."""
    _gpg(home, "--passphrase", "", "--quick-gen-key", uid, "ed25519", "sign", "never")
    fprs = [
        line.split(":")[9]
        for line in _gpg(home, "--with-colons", "--list-secret-keys", uid).splitlines()
        if line.startswith("fpr")
    ]
    primary = fprs[0]
    _gpg(
        home, "--passphrase", "", "--quick-add-key", primary, "cv25519", "encr", "never"
    )
    fprs = [
        line.split(":")[9]
        for line in _gpg(home, "--with-colons", "--list-secret-keys", uid).splitlines()
        if line.startswith("fpr")
    ]
    return primary, fprs[1]


@pytest.fixture(scope="session")
def keyring(tmp_path_factory):
    """A keyring holding two host secret keys, plus a foreign host whose
    secret key is NOT in it (its public key is exported only)."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed in this environment")
    base = tmp_path_factory.mktemp("gnupg")
    home = base / "home"
    home.mkdir(mode=0o700)
    host1, host1_sub = _new_key(home, "Dummy Host1 <host1@example.invalid>")
    host2, _ = _new_key(home, "Dummy Host2 <host2@example.invalid>")
    foreign_home = base / "foreign"
    foreign_home.mkdir(mode=0o700)
    foreign, _ = _new_key(foreign_home, "Dummy Foreign <foreign@example.invalid>")
    pubs = {}
    for name, fpr, h in (
        ("host1", host1, home),
        ("host2", host2, home),
        ("foreign", foreign, foreign_home),
    ):
        pubs[name] = (fpr, _gpg(h, "--armor", "--export", fpr))
    yield {"home": home, "pubs": pubs, "host1_sub": host1_sub}
    for h in (home, foreign_home):
        subprocess.run(
            ["gpgconf", "--homedir", str(h), "--kill", "gpg-agent"],
            capture_output=True,
            check=False,
        )


class PwEnv:
    """One hermetic store + recipient repo, and helpers to drive the real CLI."""

    def __init__(self, root: Path, keyring: dict):
        self.root = root
        self.keyring = keyring
        self.home = root / "home"
        self.store = root / "store"
        self.repo = root / "repo"
        self.tmpdir = root / "tmp"
        for d in (self.home, self.repo / "src" / ".gnupg.d", self.tmpdir):
            d.mkdir(parents=True)
        os.chmod(self.home, 0o700)
        env = {k: v for k, v in os.environ.items() if k not in CLEAN_ENV_DROP}
        env.update(
            HOME=str(self.home),
            GNUPGHOME=str(keyring["home"]),
            PW_DIR=str(self.store),
            PW_REPO=str(self.repo),
            TMPDIR=str(self.tmpdir),
            PYTHONPATH=os.pathsep.join(
                [str(SRC)] + [p for p in [env.get("PYTHONPATH")] if p]
            ),
            LANG="C.UTF-8",
        )
        self.env = env

    # recipients ---------------------------------------------------------
    def add_recipient(
        self, host: str, *, fingerprint: str | None = None, public: bool = True
    ):
        fpr, pub = self.keyring["pubs"].get(host, (None, None))
        d = self.repo / "src" / ".gnupg.d" / host
        d.mkdir(parents=True, exist_ok=True)
        (d / "fingerprint").write_text((fingerprint or fpr) + "\n")
        if public and pub:
            (d / "public.asc").write_text(pub)
        return d

    # CLI ----------------------------------------------------------------
    def cli(
        self, *args: str, data: bytes | None = None, **kw
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "scitex_security", "secret", *args],
            input=data if data is not None else b"",
            capture_output=True,
            env=self.env,
            cwd=str(self.root),
            timeout=120,
            **kw,
        )

    def put(self, name: str, value: bytes) -> None:
        r = self.cli("encrypt", "-t", name, data=value)
        assert r.returncode == 0, r.stderr.decode()

    def get(self, name: str, *extra: str) -> subprocess.CompletedProcess:
        return self.cli("decrypt", "-t", name, *extra)


@pytest.fixture
def pw(tmp_path, keyring):
    """A hermetic store; the in-process Python API sees the same environment
    (set here and restored on teardown)."""
    env = PwEnv(tmp_path, keyring)
    env.add_recipient("host1")
    env.add_recipient("host2")
    saved = {k: os.environ.get(k) for k in CLEAN_ENV_DROP + ("HOME", "TMPDIR")}
    for k in CLEAN_ENV_DROP:
        os.environ.pop(k, None)
    for k in ("HOME", "GNUPGHOME", "PW_DIR", "PW_REPO", "TMPDIR"):
        os.environ[k] = env.env[k]
    try:
        yield env
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
