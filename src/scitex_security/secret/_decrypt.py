#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_decrypt.py

"""Retrieve a secret from the store, byte-exact.

Decryption goes into a FRESH path inside a private 0700 temp dir (never a
shell variable, never a pre-existing file), is size-checked (empty or
oversized results fail loud), and is then streamed to its consumer:
returned as bytes, copied to stdout by the CLI, or published at ``out``.

``out`` is created fresh with mode 0600 and never overwrites: the bytes go
into a ``mkstemp`` file beside it (O_CREAT|O_EXCL), which is then
hard-linked into place, so a path that appears meanwhile is refused rather
than clobbered, and no reader sees a half-written file. A directory that
others can write to, or that someone else owns, is refused.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Iterator, Optional, Sequence, Tuple, Union

from ._common import MAX_SECRET_BYTES, SecretError, bash_quote, err, warn, wipe
from ._gpg import decrypt_file, run_gpg
from ._store import candidate_stores, resolve_target

COMMAND = "scitex-security secret decrypt"


# ---------------------------------------------------------------- -o FILE
def check_output_path(out: "str | os.PathLike[str]") -> Path:
    """Refuse an output path that is unsafe to hold a secret."""
    out = Path(out)
    if out.exists() or out.is_symlink():
        raise SecretError(
            f"REFUSING -o {out}: it already exists (never overwritten). "
            "Remove it or pick a new name."
        )
    d = out.parent
    if not d.is_dir():
        raise SecretError(f"REFUSING -o {out}: directory {d} does not exist.")
    st = d.stat()
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        raise SecretError(
            f"REFUSING -o {out}: {d} is group/world-writable (mode {mode:o}).",
            [
                (
                    "err",
                    "  Use a directory only you can write, e.g.:  mkdir -m 700 ~/.private "
                    f"&& {COMMAND} ... -o ~/.private/{out.name}",
                ),
                ("err", "  (or $XDG_RUNTIME_DIR, which is 0700 on systemd hosts)"),
            ],
        )
    if st.st_uid not in (os.getuid(), 0):
        raise SecretError(
            f"REFUSING -o {out}: {d} is owned by uid {st.st_uid}, not you."
        )
    return out


def _publish(staged: Path, out: Path) -> None:
    try:
        fd, stage = tempfile.mkstemp(prefix=".decrypt.", dir=str(out.parent))
    except OSError:
        raise SecretError(f"could not create a file in {out.parent}") from None
    stage = Path(stage)
    try:
        os.fchmod(fd, 0o600)
        with open(staged, "rb") as src, os.fdopen(fd, "wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
    except OSError:
        wipe(stage)
        raise SecretError(f"could not write {stage}") from None
    try:
        os.link(stage, out)
    except OSError:
        wipe(stage)
        if out.exists() or out.is_symlink():
            raise SecretError(
                f"REFUSING -o {out}: it appeared while decrypting (never overwritten)."
            ) from None
        raise SecretError(
            f"could not create {out} (this filesystem may not support hard links)."
        ) from None
    stage.unlink()  # the secret now lives only at out


def shred_hint(out: "str | os.PathLike[str]") -> str:
    """The stderr reminder printed after ``-o`` (a plaintext file outlives
    the command)."""
    return f"Remove when done / 使用後に削除: shred -u -- {bash_quote(str(out))}"


# ------------------------------------------------------- legacy key import
def _inside_git_checkout(path: Path) -> Optional[Path]:
    for parent in [path] + list(path.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _key_perms_ok(key_file: Path) -> bool:
    return not stat.S_IMODE(key_file.stat().st_mode) & 0o077


def import_store_key(key_file: Path) -> bool:
    """Import a legacy per-target ``NAME.key`` (pre-recipient-list stores).

    Fail-closed: a key readable beyond its owner is not imported, and
    neither is any key while the keyring is a symlink into a git checkout
    (importing would write secret key material into a working tree).
    """
    if not key_file.is_file():
        return False
    if not _key_perms_ok(key_file):
        err(f"REFUSING to import {key_file}: readable beyond its owner")
        err(f'  Lock it down first:  chmod 600 "{key_file}"')
        return False
    gh = Path(os.environ.get("GNUPGHOME") or Path.home() / ".gnupg")
    if gh.is_symlink():
        real = gh.resolve()
        checkout = _inside_git_checkout(real)
        if checkout is not None:
            err(
                f"REFUSING to import: {gh} is a symlink into a git checkout ({checkout})"
            )
            err(f"  -> {real}")
            err("  Importing there writes secret key material into a git working tree.")
            err("  Make it a real directory first:")
            err(
                f'    cp -a "{real}" ~/.gnupg.real && rm "{gh}" && mv ~/.gnupg.real "{gh}" && chmod 700 "{gh}"'
            )
            return False
    if not gh.is_dir():
        gh.mkdir(parents=True, mode=0o700)
    if (
        run_gpg(
            "--quiet", "--batch", "--import", str(key_file), quiet_stderr=False
        ).returncode
        == 0
    ):
        warn(f"imported the store's key for this target from {key_file}")
        return True
    err(f"failed to import {key_file}")
    return False


def _decrypt_ssl(key_file: Path, enc_file: Path, out_file: Path) -> bool:
    # -in, not a stdin redirect: LibreSSL's pkeyutl (macOS) reads no
    # ciphertext from stdin.
    openssl = shutil.which("openssl")
    if openssl is None:
        return False
    return (
        subprocess.run(
            [
                openssl,
                "pkeyutl",
                "-decrypt",
                "-inkey",
                str(key_file),
                "-in",
                str(enc_file),
                "-out",
                str(out_file),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


# -------------------------------------------------------------- decryption
@contextlib.contextmanager
def staged_plaintext(store: Path, name: str) -> Iterator[Path]:
    """Decrypt ``store/name`` into a 0600 file in a private temp dir.

    The file is wiped (shredded) and the dir removed on exit, whatever
    happens.
    """
    enc_file = store / name
    key_file = store / (name.rsplit(".", 1)[0] + ".key")
    ext = name.rsplit(".", 1)[-1]
    old_umask = os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="scitex-secret."))
    tmp = work / "secret"
    try:
        if ext == "gpg":
            if not decrypt_file(enc_file, tmp):
                # SELF-HEAL ONCE: a first failure usually means "this host has
                # the legacy key file but never imported it". Retry from a
                # fresh path.
                wipe(tmp)
                if not (
                    key_file.is_file()
                    and import_store_key(key_file)
                    and decrypt_file(enc_file, tmp)
                ):
                    raise SecretError(f"Decryption FAILED for {enc_file}.")
        elif ext == "ssl":
            warn(
                "the .ssl format is legacy (private key beside the ciphertext); prefer .gpg"
            )
            if not key_file.is_file():
                raise SecretError(f"Private key not found: {key_file}")
            if not _decrypt_ssl(key_file, enc_file, tmp):
                raise SecretError(f"Decryption FAILED for {enc_file}.")
        else:
            raise SecretError(f"Unsupported extension: .{ext} (expected .gpg or .ssl)")
        os.chmod(tmp, 0o600)
        size = tmp.stat().st_size
        if size == 0:
            raise SecretError(f"Decryption produced an EMPTY secret for {enc_file}.")
        if size > MAX_SECRET_BYTES:
            raise SecretError(
                f"Decryption produced {size} bytes (limit {MAX_SECRET_BYTES}); refusing."
            )
        yield tmp
    finally:
        wipe(tmp)
        shutil.rmtree(work, ignore_errors=True)
        os.umask(old_umask)


def decrypt(
    target: str,
    out: "str | os.PathLike[str] | None" = None,
    *,
    yes: bool = False,
    include_noise: bool = False,
    stores: Optional[Sequence[Path]] = None,
) -> Union[bytes, Path]:
    """Decrypt ``target`` from the store.

    Parameters
    ----------
    target : str
        Bare store name; the extension may be omitted when only one of
        ``NAME.gpg`` / ``NAME.ssl`` exists.
    out : path, optional
        Publish the secret at this fresh 0600 path (never overwrites; the
        directory must be private) and return the path instead of bytes.
    yes : bool
        Accept a fuzzy match, only when exactly one target contains ``target``.
    include_noise : bool
        Let suggestions include ``bash-config-*`` / ``bash-archive-*``.

    Returns
    -------
    bytes or Path
        The exact stored bytes, or ``out`` when given.

    Raises
    ------
    SecretError
        A miss (with "did you mean" notes), an unsafe ``out``, or a failed
        or empty decryption.
    """
    store, name = resolve(target, yes=yes, include_noise=include_noise, stores=stores)
    out_path = check_output_path(out) if out is not None else None
    with staged_plaintext(store, name) as tmp:
        if out_path is None:
            return tmp.read_bytes()
        _publish(tmp, out_path)
        return out_path


def resolve(
    target: str,
    *,
    yes: bool = False,
    include_noise: bool = False,
    stores: Optional[Sequence[Path]] = None,
) -> Tuple[Path, str]:
    """:func:`resolve_target` with the decrypt command's hint wording."""
    return resolve_target(
        target,
        yes=yes,
        include_noise=include_noise,
        stores=stores if stores is not None else candidate_stores(),
        command=COMMAND,
    )


def tty_refusal(name: str) -> SecretError:
    stem = name.rsplit(".", 1)[0]
    return SecretError(
        f"REFUSING to print the secret for {name} to a terminal.",
        [
            f"  to a file:  {COMMAND} -t {name} -o ~/{stem}.secret   (0600, never overwrites)",
            f'  captured:   PW="$({COMMAND} -t {name})"   or pipe it:  {COMMAND} -t {name} | cmd',
            f"  on screen anyway:  {COMMAND} -t {name} --force-tty",
        ],
    )


__all__ = ["decrypt", "resolve", "staged_plaintext", "check_output_path", "shred_hint"]

# EOF
