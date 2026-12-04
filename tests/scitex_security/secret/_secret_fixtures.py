"""Shared fixtures for the password-store tests (imported by each test module;
not a conftest.py, so it cannot shadow another directory's `conftest`): REAL gpg, throwaway keys, temp stores.

Hermetic by construction. Every test gets its own HOME, PW_DIR, PW_REPO and
TMPDIR under tmp_path, and a GNUPGHOME holding keys generated here without
a passphrase. PW_DIR and PW_REPO are ALWAYS set explicitly: the real store
and the real dotfiles are never read, listed or written (an explicit PW_DIR
is exclusive by contract). Every secret is a dummy value.
"""

from __future__ import annotations

import os
import pty
import select
import shutil
import stat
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


def _make_keyring(base: Path):
    """A keyring holding two host secret keys, plus a foreign host whose
    secret key is NOT in it (its public key is exported only)."""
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
    return {"home": home, "pubs": pubs, "host1_sub": host1_sub}


def _kill_agents(base: Path) -> None:
    for h in (base / "home", base / "foreign"):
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
        """Arrange-step helper: store through the in-process API (real gpg),
        saving an interpreter start per entry; the CLI is exercised where it
        is the behaviour under test."""
        from scitex_security.secret import encrypt

        encrypt(name, value, store=self.store, repo=self.repo)

    def get(self, name: str, *extra: str) -> subprocess.CompletedProcess:
        return self.cli("decrypt", "-t", name, *extra)


@pytest.fixture
def pw(tmp_path):
    """A hermetic store; the in-process Python API sees the same environment
    (set here and restored on teardown)."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed in this environment")
    gnupg = tmp_path / "gnupg"
    gnupg.mkdir()
    keyring = _make_keyring(gnupg)
    root = tmp_path / "pw"
    root.mkdir()
    env = PwEnv(root, keyring)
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
        _kill_agents(gnupg)


# --- shared helpers and data-population fixtures ---------------------------
BINARY = b"\x00\x01dummy\xff\xfe\n\x00tail\n"

CAP = 8 * 1024 * 1024


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _packets(pw, path) -> int:
    out = subprocess.run(
        ["gpg", "--batch", "--list-packets", str(path)],
        capture_output=True,
        env=pw.env,
        check=False,
    ).stdout.decode(errors="replace")
    return sum(1 for line in out.splitlines() if "pubkey enc packet" in line)


def _err(r) -> str:
    return r.stderr.decode()


@pytest.fixture
def populated(pw):
    for name in (
        "ywatanabe@example.invalid",
        "admin@example.invalid",
        "scitex",
        "support@example.invalid",
        "bash-config-0123abcd",
        "bash-archive-feedbeef",
    ):
        pw.put(f"{name}.gpg", f"dummy-{name}".encode())
    return pw


@pytest.fixture
def priv(pw):
    pw.put("svc.gpg", b"dummy-svc\n")
    d = pw.root / "priv"
    d.mkdir(mode=0o700)
    return d


def _run_on_pty(pw, *args):
    """Run the CLI with stdout on a real pseudo-terminal; return (rc, tty bytes, stderr)."""
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [sys.executable, "-m", "scitex_security", "secret", *args],
        stdin=subprocess.DEVNULL,
        stdout=slave,
        stderr=subprocess.PIPE,
        env=pw.env,
    )
    os.close(slave)
    chunks = []
    while True:
        ready, _, _ = select.select([master], [], [], 60)
        if not ready:
            break
        try:
            block = os.read(master, 4096)
        except OSError:
            break
        if not block:
            break
        chunks.append(block)
    _, err = proc.communicate(timeout=60)
    os.close(master)
    return proc.returncode, b"".join(chunks), err.decode()


@pytest.fixture
def loose_file(pw):
    src = pw.root / "plain"
    src.write_bytes(b"dummy-from-file")
    src.chmod(0o644)
    return src
