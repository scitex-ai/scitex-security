#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_encrypt.py

"""Store a secret, readable by every recipient host.

The body is encrypted once to a RECIPIENT LIST (every host's public key):
any host opens its copy with the key it generated in place, which never
leaves it. Nothing is declared stored until it is verified:

1. STRUCTURAL -- one session-key packet per recipient. Runs on any host and
   is the only check that can see a recipient being dropped.
2. ROUND TRIP -- decrypt and byte-compare, where this host holds a recipient
   secret key (retried: a fresh key can hit a transient agent failure). A
   host that is not a recipient reports COULD-NOT-ROUND-TRIP instead of
   deleting a ciphertext that is perfectly good for the others.

The previous ciphertext is kept as ``NAME.gpg.bak`` until the new one
verifies, and put back on any failure.
"""

from __future__ import annotations

import getpass
import os
import shutil
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional, Union

from ._common import (
    MAX_SECRET_BYTES,
    SecretError,
    first_line,
    is_noise,
    say,
    warn,
    wipe,
)
from ._gpg import (
    count_session_key_packets,
    decrypt_file,
    encrypt_file,
    holds_secret_key,
    import_public_keys,
    recipients,
    recipients_dir,
)
from ._store import recipient_repo, validate_target, write_store

Source = Union[str, os.PathLike, bytes, BinaryIO, None]

COMMAND = "scitex-security secret encrypt"


@dataclass(frozen=True)
class EncryptResult:
    """Outcome of :func:`encrypt` (never contains the secret)."""

    path: Path
    n_recipients: int
    round_trip: bool
    source: str

    def describe(self) -> str:
        rt = (
            "round-trip verified"
            if self.round_trip
            else "COULD-NOT-ROUND-TRIP (this host is not a recipient)"
        )
        return (
            f"stored {self.path} (secret read from {self.source}, "
            f"{self.n_recipients} recipients, {rt})"
        )


def validate_encrypt_target(target: str) -> None:
    validate_target(target)
    if target.endswith(".gpg"):
        return
    if target.endswith(".ssl"):
        raise SecretError(
            "the .ssl format is legacy (private key beside the ciphertext); "
            f"store it as {target[:-4]}.gpg"
        )
    raise SecretError(f"target needs the .gpg extension: try -t {target}.gpg")


def similar_targets(target: str, store: Path, limit: int = 5) -> list:
    """Existing targets whose name resembles ``target`` (case-insensitive
    containment either way), so a typo does not silently create a duplicate."""
    if not store.is_dir():
        return []
    stem = target[:-4].lower() if target.endswith(".gpg") else target.lower()
    out = []
    for p in sorted(store.iterdir()):
        if p.suffix not in (".gpg", ".ssl") or not p.is_file():
            continue
        lname = p.stem.lower()
        if is_noise(lname):
            continue
        if stem in lname or (len(lname) >= 3 and lname in stem):
            out.append(p.name)
        if len(out) >= limit:
            break
    return out


def check_source_perms(path: Path, allow_loose: bool) -> None:
    """A file holding a secret must be owner-only.

    A group/other-readable file has ALREADY exposed the secret; encrypting it
    quietly would hide the leak. The file is never modified here.
    """
    if not path.is_file():
        warn(f"{path} is not a regular file; cannot check its permissions, proceeding")
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if not mode & 0o077:
        return
    if allow_loose:
        warn(
            f"{path} is readable beyond its owner (mode {mode:o}); proceeding (--allow-loose-perms)"
        )
        return
    raise SecretError(
        f"{COMMAND}: ERROR: REFUSING {path}: group/others can access it (mode {mode:o}).",
        [
            ("err", f'  Fix:      chmod 600 "{path}"'),
            (
                "err",
                f'  Or pipe:  {COMMAND} -t TARGET < "{path}"   — or accept it: --allow-loose-perms',
            ),
        ],
    )


def _read_capped(fh, dest: Path) -> None:
    data = fh.read(MAX_SECRET_BYTES + 1)
    with open(dest, "wb") as out:
        out.write(data)


def _stage(source: Source, in_file: Path, target: str, allow_loose: bool) -> str:
    """Write the secret into the 0600 staging file; return where it came from."""
    if isinstance(source, bytes):
        if len(source) > MAX_SECRET_BYTES:
            in_file.write_bytes(source[: MAX_SECRET_BYTES + 1])
        else:
            in_file.write_bytes(source)
        return "bytes"
    if isinstance(source, (str, os.PathLike)):
        path = Path(source)
        if not os.access(path, os.R_OK):
            raise SecretError(f"{COMMAND}: ERROR: cannot read {path}")
        check_source_perms(path, allow_loose)
        with open(path, "rb") as fh:
            _read_capped(fh, in_file)
        return "file"
    if source is not None:
        _read_capped(source, in_file)
        return "stream"
    stdin = sys.stdin
    if stdin is not None and stdin.isatty():
        # No echo, no history, nothing in the process table. A getpass that
        # would fall back to an echoing stream is refused, not tolerated.
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                # audit-cli: interactive-ok -- stdin and -f FILE are the scripted paths; this hidden prompt is the TTY-only third way (never argv)
                typed = getpass.getpass(
                    f"secret for {target} (input hidden): ", stream=sys.stderr
                )
            except getpass.GetPassWarning:
                raise SecretError(
                    f"{COMMAND}: ERROR: cannot read a hidden value here; pipe it or use -f FILE"
                ) from None
        in_file.write_bytes(typed.encode())
        del typed
        return "hidden prompt"
    _read_capped(stdin.buffer, in_file)
    return "stdin"


def _restore_or_remove(enc_file: Path) -> None:
    """Put the previous ciphertext back, or leave nothing: a half-written file
    would show up in the store's own listing as a target."""
    bak = enc_file.with_name(enc_file.name + ".bak")
    if bak.is_file():
        os.replace(bak, enc_file)
        warn(f"restored the previous {enc_file}")
    else:
        enc_file.unlink(missing_ok=True)


def encrypt(
    target: str,
    source: Source = None,
    *,
    allow_loose_perms: bool = False,
    store: Optional[Path] = None,
    repo: Optional[Path] = None,
    recipient_dir: Optional[Path] = None,
) -> EncryptResult:
    """Encrypt a secret into the store as ``target`` (a bare ``NAME.gpg``).

    Parameters
    ----------
    target : str
        Bare filename ending ``.gpg``.
    source : path, bytes, binary stream, or None
        A path must be owner-only (0600) unless ``allow_loose_perms``.
        ``None`` reads stdin, or offers a hidden prompt when stdin is a TTY.
        There is deliberately no way to pass the secret as a string argument
        of the CLI.
    store, repo : Path, optional
        Override ``$PW_DIR`` / ``$PW_REPO`` resolution.
    recipient_dir : Path, optional
        Encrypt to the keys in this directory (``<name>/fingerprint`` and
        ``public.asc``) instead of the repo's host keys. Used for the
        restricted class, whose only recipient is the grant keeper.

    Returns
    -------
    EncryptResult

    Raises
    ------
    SecretError
        On any refusal or failed verification; the store is left as it was.
    """
    validate_encrypt_target(target)
    store = store if store is not None else write_store()
    if recipient_dir is None:
        repo = repo if repo is not None else recipient_repo()
        keys_dir = recipients_dir(repo)
    else:
        keys_dir = Path(recipient_dir)

    if not (store / target).is_file():
        similar = similar_targets(target, store)
        if similar:
            warn(f"{target} is a NEW target; existing targets with a similar name:")
            for name in similar:
                say(f"  {name}")
            warn("  (if you meant one of those, abort and re-run with its exact name)")
        else:
            say(f"{target} is a new target")

    old_umask = os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="scitex-secret."))
    try:
        in_file = work / "plain"
        fd = os.open(in_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        src = _stage(source, in_file, target, allow_loose_perms)
        size = in_file.stat().st_size
        if size == 0:
            raise SecretError(
                f"{COMMAND}: ERROR: the secret is empty; refusing to store nothing"
            )
        if size > MAX_SECRET_BYTES:
            raise SecretError(
                f"{COMMAND}: ERROR: input is {size} bytes (limit {MAX_SECRET_BYTES}); refusing"
            )

        # Refuse on zero BEFORE touching the store: an "encrypted" file nobody
        # can open looks exactly like a stored secret.
        recips = recipients(directory=keys_dir)
        if not recips:
            raise SecretError(
                f"{COMMAND}: ERROR: no recipients found under {keys_dir}",
                ["  Publish at least one host key first:  pw-host-key.sh generate"],
            )
        import_public_keys(recips)

        store.mkdir(parents=True, exist_ok=True)
        os.chmod(store, 0o700)
        enc_file = store / target
        if enc_file.is_file():
            shutil.copy2(enc_file, enc_file.with_name(enc_file.name + ".bak"))

        say(f"encrypting to {len(recips)} recipient(s)")
        if not encrypt_file(in_file, enc_file, recips):
            _restore_or_remove(enc_file)
            raise SecretError(f"{COMMAND}: ERROR: gpg encryption failed")
        os.chmod(enc_file, 0o600)

        n_pkt = count_session_key_packets(enc_file)
        if n_pkt != len(recips):
            _restore_or_remove(enc_file)
            raise SecretError(
                f"{COMMAND}: ERROR: ciphertext carries {n_pkt} session-key packet(s) for "
                f"{len(recips)} recipient(s) — a recipient was dropped"
            )

        round_trip = False
        if holds_secret_key(recips):
            rt_file, rt_err = work / "roundtrip", work / "gpg.err"
            ok = False
            for attempt in range(3):
                if decrypt_file(enc_file, rt_file, stderr_to=rt_err):
                    os.chmod(rt_file, 0o600)
                    ok = rt_file.read_bytes() == in_file.read_bytes()
                if ok:
                    break
                wipe(rt_file)
                if attempt < 2:
                    time.sleep(1)
            if not ok:
                why = first_line(rt_err)
                _restore_or_remove(enc_file)
                raise SecretError(
                    f"{COMMAND}: ERROR: the new ciphertext does not decrypt back to the "
                    f"input on this host{f' ({why})' if why else ''}"
                )
            round_trip = True
        else:
            warn(
                "COULD-NOT-ROUND-TRIP (this host is not a recipient) — the structural "
                f"check passed ({n_pkt}/{len(recips)} recipients), but nothing on this "
                "host can prove the plaintext survived"
            )
        enc_file.with_name(enc_file.name + ".bak").unlink(missing_ok=True)
        return EncryptResult(enc_file, len(recips), round_trip, src)
    finally:
        for p in work.iterdir() if work.is_dir() else ():
            wipe(p)
        shutil.rmtree(work, ignore_errors=True)
        os.umask(old_umask)


# EOF
