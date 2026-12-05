#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_gpg.py

"""gpg plumbing and the recipient list.

Every gpg call reads and writes FILES given by path. No secret is ever
placed on argv (argv is visible to every user on the host via ``ps`` and
lands in audit logs), and no secret travels through a pipe into gpg.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Mapping, Optional, Sequence

from ._common import SecretError, warn
from ._store import RECIPIENTS_SUBDIR, recipient_repo

#: Searched when ``$PW_GPG`` is unset: gpg is not always on a
#: non-interactive PATH (on macOS it lives in Homebrew).
GPG_CANDIDATES = (
    "gpg",
    "/opt/homebrew/bin/gpg",
    "/usr/local/bin/gpg",
    "/opt/local/bin/gpg",
    "/usr/bin/gpg",
)


def gpg_binary(environ: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if environ is None else environ
    if env.get("PW_GPG"):
        return env["PW_GPG"]
    for c in GPG_CANDIDATES:
        found = shutil.which(c)
        if found:
            return found
    raise SecretError("no gpg found. Set PW_GPG=/path/to/gpg.")


def run_gpg(
    *args: str, quiet_stderr: bool = True, stderr_to: Optional[Path] = None
) -> subprocess.CompletedProcess:
    """Run gpg with ``args`` (paths and fingerprints only, never a secret).

    stdout is captured (it must never reach ours); stderr is discarded,
    written to ``stderr_to``, or passed through to our stderr.
    """
    if stderr_to is not None:
        with open(stderr_to, "wb") as fh:
            return subprocess.run(
                [gpg_binary(), *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=fh,
                check=False,
            )
    return subprocess.run(
        [gpg_binary(), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL if quiet_stderr else None,
        check=False,
    )


# ---------------------------------------------------------------- recipients
@dataclass(frozen=True)
class Recipient:
    """A host key the store encrypts to."""

    host: str
    fingerprint: str
    public_key: Optional[Path]


def recipients_dir(repo: Optional[Path] = None) -> Path:
    return (repo if repo is not None else recipient_repo()) / RECIPIENTS_SUBDIR


def recipients(
    repo: Optional[Path] = None,
    *,
    quiet: bool = False,
    directory: Optional[Path] = None,
) -> List[Recipient]:
    """The validated, deduplicated recipient list.

    Each ``<repo>/src/.gnupg.d/<host>/fingerprint`` must be 40-64 hex
    characters. The format is enforced, not assumed: a malformed file
    decrypts nothing, and an attacker's extra "recipient" would silently
    receive every future secret. A duplicate fingerprint counts once.

    ``directory`` names the recipient directory itself (``<host>/fingerprint``
    entries directly inside it) instead of ``<repo>/src/.gnupg.d``; the
    restricted class keeps its keeper key that way, apart from the host keys.

    Returns an empty list when there are none; :func:`encrypt` refuses that.
    """
    rdir = Path(directory) if directory is not None else recipients_dir(repo)
    out: List[Recipient] = []
    seen = set()
    if not rdir.is_dir():
        return out
    for d in sorted(p for p in rdir.iterdir() if p.is_dir()):
        fp_file = d / "fingerprint"
        if not fp_file.is_file():
            continue
        fpr = "".join(fp_file.read_text(errors="replace").split())
        if not fpr:
            continue
        if any(c not in "0123456789abcdefABCDEF" for c in fpr):
            raise SecretError(f"bad fingerprint in {fp_file} (not hex)")
        if not 40 <= len(fpr) <= 64:
            raise SecretError(
                f"bad fingerprint in {fp_file} (length {len(fpr)}, expected 40-64 hex)"
            )
        if fpr.upper() in seen:
            if not quiet:
                warn(f"duplicate recipient {fpr} in {d}/ — counting once")
            continue
        seen.add(fpr.upper())
        pub = d / "public.asc"
        out.append(Recipient(d.name, fpr, pub if pub.is_file() else None))
    return out


def import_public_keys(recips: Sequence[Recipient]) -> None:
    for r in recips:
        if r.public_key is not None:
            run_gpg("--quiet", "--batch", "--import", str(r.public_key))


def holds_secret_key(recips: Sequence[Recipient]) -> bool:
    """True when this keyring can decrypt for at least one recipient."""
    return any(
        run_gpg("--batch", "--list-secret-keys", r.fingerprint).returncode == 0
        for r in recips
    )


def count_session_key_packets(enc_file: Path) -> int:
    proc = run_gpg("--batch", "--list-packets", str(enc_file))
    return sum(
        1
        for line in proc.stdout.decode(errors="replace").splitlines()
        if "pubkey enc packet" in line
    )


def encrypt_file(in_file: Path, enc_file: Path, recips: Sequence[Recipient]) -> bool:
    """Encrypt ``in_file`` to every recipient (``--trust-model always``:
    host keys are not cross-signed; publishing them in the repo is the trust
    decision)."""
    args = ["--batch", "--yes", "--armor", "--trust-model", "always"]
    for r in recips:
        args += ["--recipient", r.fingerprint]
    args += ["--output", str(enc_file), "--encrypt", str(in_file)]
    return run_gpg(*args).returncode == 0


def decrypt_file(
    enc_file: Path, out_file: Path, stderr_to: Optional[Path] = None
) -> bool:
    """Decrypt into ``out_file``, which must be a FRESH path: gpg --output to
    an existing empty file fails ("handle plaintext failed")."""
    return (
        run_gpg(
            "--quiet",
            "--batch",
            "--output",
            str(out_file),
            "--decrypt",
            str(enc_file),
            stderr_to=stderr_to,
        ).returncode
        == 0
    )


# EOF
