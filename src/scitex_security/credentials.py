#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials.py

"""Local password-store credentials — encrypt/decrypt/list secrets with GPG.

This module is the canonical home of the password-store logic previously
carried as ``encrypt.sh`` / ``decrypt.sh`` shell scripts. The security
contract is unchanged:

* Secrets never appear in argv, logs, or error messages. GPG always reads
  the plaintext from a file operand, never from a command line.
* Shell variables are never used as the secret carrier: ``$(...)`` strips
  trailing newlines and cannot hold NUL bytes, so every byte moves through
  0700 staging directories and comparisons hash files, not strings.
* ``decrypt_secret`` returns the exact stored bytes — nothing added,
  nothing trimmed.
* Fail closed: empty input, oversize input, path traversal, zero
  recipients, and failed round-trips all raise instead of storing.

Operator paths are NOT hard-coded here. Both locations are DATA stores
in the scitex-dev local-state contract, so they resolve with
``scitex_config._ecosystem.local_state.user_path`` (never shadowed by a
project checkout, relocated by ``$SCITEX_DIR``):

* store: ``$SCITEX_DIR/security/credentials/``; explicit override
  ``$SCITEX_SECURITY_CREDENTIALS_DIR``. ``$PW_DIR`` is a deprecated alias
  kept for one minor version and warns when used.
* recipients: ``$SCITEX_DIR/security/recipients/`` (layout:
  ``<host>/fingerprint`` plus ``<host>/public.asc``); explicit override
  ``$SCITEX_RECIPIENTS_DIR``.

Consumers (for example scitex-notification's ``PASSWORD_COMMAND`` port)
call this package's CLI; they never read its directory.

There is intentionally no MCP tool for these functions: a model-facing
read-secret endpoint is a secret-exfiltration surface. Local CLI only.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import warnings
from pathlib import Path
from typing import Optional

from scitex_config._ecosystem import local_state

MAX_SECRET_BYTES = 8 * 1024 * 1024

_FINGERPRINT_RE = re.compile(r"^[0-9A-Fa-f]{40,64}$")


class CredentialsError(RuntimeError):
    """A credential operation failed. The message never contains secrets."""


def _gpg() -> str:
    override = os.environ.get("PW_GPG")
    if override:
        return override
    found = shutil.which("gpg")
    if not found:
        raise CredentialsError("no gpg found (set PW_GPG=/path/to/gpg)")
    return found


def resolve_store(store: Optional[str] = None) -> Path:
    """Return the password-store directory, creating it (0700) if needed."""
    raw = store or os.environ.get("SCITEX_SECURITY_CREDENTIALS_DIR")
    if not raw and os.environ.get("PW_DIR"):
        warnings.warn(
            "PW_DIR is deprecated; set SCITEX_SECURITY_CREDENTIALS_DIR or use "
            "the default $SCITEX_DIR/security/credentials/",
            DeprecationWarning,
            stacklevel=2,
        )
        raw = os.environ["PW_DIR"]
    path = (
        Path(raw).expanduser()
        if raw
        else local_state.user_path("security", "credentials")
    )
    try:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError as exc:
        raise CredentialsError(f"cannot prepare store at {path}: {exc}") from exc
    return path


def resolve_recipients_dir(recipients: Optional[str] = None) -> Path:
    """Return the recipient-keys directory (``<host>/{fingerprint,public.asc}``)."""
    raw = recipients or os.environ.get("SCITEX_RECIPIENTS_DIR")
    if raw:
        return Path(raw).expanduser()
    return local_state.user_path("security", "recipients")


def validate_target(target: str, extensions: tuple = (".gpg",)) -> str:
    """Reject anything that is not a bare filename with an allowed suffix."""
    if not target or "/" in target or "\\" in target or ".." in target:
        raise CredentialsError(
            f"bad target {target!r}: use a bare filename like 'name.gpg'"
        )
    if not target.endswith(extensions):
        raise CredentialsError(
            f"unsupported extension for {target!r} (expected {extensions})"
        )
    return target


def _read_fingerprint(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except OSError as exc:
        raise CredentialsError(f"cannot read {path}: {exc}") from exc
    value = re.sub(r"\s+", "", text)
    if not _FINGERPRINT_RE.match(value):
        raise CredentialsError(f"bad fingerprint in {path} (not 40-64 hex)")
    return value


def load_recipients(recipients_dir: Path) -> list:
    """Import recipient keys and return validated ``--recipient`` args.

    Raises when no recipients exist: an "encrypted" file nobody can open
    is worse than no file, because it looks stored.
    """
    if not recipients_dir.is_dir():
        raise CredentialsError(f"no recipients under {recipients_dir}")
    gpg = _gpg()
    args: list = []
    seen: set = set()
    for host_dir in sorted(recipients_dir.iterdir()):
        if not host_dir.is_dir():
            continue
        fingerprint_file = host_dir / "fingerprint"
        if not fingerprint_file.is_file():
            continue
        public_key = host_dir / "public.asc"
        if public_key.is_file():
            subprocess.run(
                [gpg, "--quiet", "--batch", "--import", str(public_key)],
                capture_output=True,
                check=False,
            )
        value = _read_fingerprint(fingerprint_file)
        if value in seen:
            continue
        seen.add(value)
        args += ["--recipient", value]
    if not args:
        raise CredentialsError(f"no recipients under {recipients_dir}")
    return args


def _packet_count(enc_file: Path) -> int:
    proc = subprocess.run(
        [_gpg(), "--batch", "--list-packets", str(enc_file)],
        capture_output=True,
        check=False,
    )
    return sum(
        1
        for line in proc.stdout.decode("ascii", "replace").splitlines()
        if "pubkey enc packet" in line
    )


def _has_secret_key(fingerprint: str) -> bool:
    proc = subprocess.run(
        [_gpg(), "--list-secret-keys", fingerprint],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encrypt_secret(
    data: bytes,
    target: str,
    *,
    store: Optional[str] = None,
    recipients: Optional[str] = None,
    overwrite: bool = False,
) -> dict:
    """Encrypt ``data`` into the store as ``target`` (e.g. ``"name.gpg"``).

    ``data`` must be non-empty and within :data:`MAX_SECRET_BYTES`.
    Without ``overwrite=True``, an existing target raises instead of
    being replaced. Returns ``{"target", "recipients", "round_trip"}`` —
    never the secret.
    """
    validate_target(target)
    if not data:
        raise CredentialsError("the secret is empty; refusing to store nothing")
    if len(data) > MAX_SECRET_BYTES:
        raise CredentialsError(
            f"input is {len(data)} bytes (limit {MAX_SECRET_BYTES}); refusing"
        )
    store_dir = resolve_store(store)
    enc_file = store_dir / target
    if enc_file.exists() and not overwrite:
        raise CredentialsError(f"{enc_file} exists; pass overwrite=True to replace it")
    recipients_dir = resolve_recipients_dir(recipients)
    recipient_args = load_recipients(recipients_dir)

    backup: Optional[Path] = None
    if enc_file.exists():
        # Keep the previous ciphertext until the new one is verified.
        backup = enc_file.with_name(enc_file.name + ".bak")
        shutil.copy2(enc_file, backup)

    def restore() -> None:
        if backup is not None:
            if backup.exists():
                shutil.move(str(backup), str(enc_file))
        else:
            try:
                enc_file.unlink()
            except FileNotFoundError:
                pass

    tmpdir = Path(tempfile.mkdtemp(prefix="scitex-cred-"))
    try:
        os.chmod(tmpdir, 0o700)
        staged = tmpdir / "plain"
        staged.write_bytes(data)
        os.chmod(staged, 0o600)
        proc = subprocess.run(
            [_gpg(), "--batch", "--yes", "--armor", "--trust-model", "always"]
            + recipient_args
            + ["--output", str(enc_file), "--encrypt", str(staged)],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            restore()
            raise CredentialsError("gpg encryption failed")
        os.chmod(enc_file, 0o600)

        # Structural check: one session-key packet per recipient. Runs on
        # any host and is the only check that sees a dropped recipient.
        packets = _packet_count(enc_file)
        expected = len(recipient_args) // 2
        if packets != expected:
            restore()
            raise CredentialsError(
                f"ciphertext carries {packets} session-key packet(s) for "
                f"{expected} recipient(s) — a recipient was dropped"
            )

        # Round-trip check, only where this host holds a secret key.
        # Decrypts into a FRESH path: gpg --output to a pre-existing empty
        # file fails ("handle plaintext failed"), while a fresh path works.
        round_trip = "COULD-NOT-ROUND-TRIP (this host is not a recipient)"
        fingerprints = recipient_args[1::2]
        if any(_has_secret_key(fpr) for fpr in fingerprints):
            verified = False
            last_error = ""
            for _ in range(3):
                candidate = tmpdir / "roundtrip"
                try:
                    candidate.unlink()
                except FileNotFoundError:
                    pass
                proc = subprocess.run(
                    [
                        _gpg(),
                        "--quiet",
                        "--batch",
                        "--output",
                        str(candidate),
                        "--decrypt",
                        str(enc_file),
                    ],
                    capture_output=True,
                    check=False,
                )
                if proc.returncode == 0:
                    os.chmod(candidate, 0o600)
                    if _sha256_file(candidate) == _sha256_file(staged):
                        verified = True
                        break
                lines = proc.stderr.decode("ascii", "replace").strip().splitlines()
                last_error = lines[0] if lines else ""
            if not verified:
                restore()
                suffix = f" ({last_error})" if last_error else ""
                raise CredentialsError(
                    "the new ciphertext does not decrypt back to the input"
                    f" on this host{suffix}"
                )
            round_trip = "round-trip verified"
        if backup is not None and backup.exists():
            backup.unlink()
        return {
            "target": target,
            "recipients": expected,
            "round_trip": round_trip,
        }
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def decrypt_secret(target: str, *, store: Optional[str] = None) -> bytes:
    """Return the exact stored bytes for ``target`` — nothing added or trimmed."""
    validate_target(target, extensions=(".gpg", ".ssl"))
    store_dir = resolve_store(store)
    enc_file = store_dir / target
    if not enc_file.is_file():
        raise CredentialsError(f"target {target!r} not found in {store_dir}")
    if enc_file.suffix == ".ssl":
        raise CredentialsError(
            ".ssl targets need their legacy private key; use gpg targets"
        )
    tmpdir = Path(tempfile.mkdtemp(prefix="scitex-cred-"))
    try:
        os.chmod(tmpdir, 0o700)
        out = tmpdir / "secret"
        proc = subprocess.run(
            [
                _gpg(),
                "--quiet",
                "--batch",
                "--output",
                str(out),
                "--decrypt",
                str(enc_file),
            ],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            lines = proc.stderr.decode("ascii", "replace").strip().splitlines()
            suffix = f" ({lines[0]})" if lines else ""
            raise CredentialsError(f"decryption failed for {target!r}{suffix}")
        data = out.read_bytes()
        if not data:
            raise CredentialsError(
                f"decryption produced an empty secret for {target!r}"
            )
        if len(data) > MAX_SECRET_BYTES:
            raise CredentialsError(
                f"decryption produced {len(data)} bytes "
                f"(limit {MAX_SECRET_BYTES}); refusing"
            )
        return data
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def list_targets(store: Optional[str] = None) -> list:
    """Return sorted store target names (``*.gpg`` / ``*.ssl``)."""
    store_dir = resolve_store(store)
    return sorted(
        entry.name
        for entry in store_dir.iterdir()
        if entry.is_file() and entry.suffix in (".gpg", ".ssl")
    )


__all__ = [
    "MAX_SECRET_BYTES",
    "CredentialsError",
    "decrypt_secret",
    "encrypt_secret",
    "list_targets",
    "load_recipients",
    "resolve_recipients_dir",
    "resolve_store",
    "validate_target",
]
