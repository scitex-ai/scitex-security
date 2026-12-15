#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_common.py

"""Shared pieces of the password store: errors, diagnostics, wiping, quoting.

HARD CONTRACT of every ``secret`` command (inherited from the shell tools
it replaces, where each rule was learned from an incident):

* stdout carries the payload only (the secret, byte-exact; or a path);
* every diagnostic goes to stderr, coloured only when stderr is a TTY,
  so a ``$(...)`` capture never picks up an error string or escape codes;
* a failure exits non-zero and never yields a plausible-looking value.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Optional, Sequence, Union

import scitex_logging as _slogging

#: Diagnostics are already formatted lines (the shell tools' exact wording),
#: so they go out unprefixed, and always to stderr.
_PLAIN = _slogging.getPlainConsole(__name__)

#: Secrets are small. Unbounded reads are a memory/disk DoS. Mirrors the
#: 8 MiB cap of the root-installed verifier on the decrypt path.
MAX_SECRET_BYTES = 8 * 1024 * 1024

#: Machine-written entries (bash.d API keys, archives): real, but rarely what
#: a human is looking for, so listings and suggestions hide them unless asked.
NOISE_PREFIXES = ("bash-config-", "bash-archive-")

Note = Union[str, "tuple[str, str]"]


class SecretError(Exception):
    """A refused or failed store operation.

    Parameters
    ----------
    message : str
        The error line (printed red on a TTY).
    notes : sequence of str or (level, str)
        Follow-up lines; plain strings print uncoloured, ``("err", text)``
        prints as an error line and ``("warn", text)`` as a warning.
    code : int
        Process exit status for the CLI: 1 for a failure, 2 for a usage error.
    """

    def __init__(self, message: str, notes: Sequence[Note] = (), code: int = 1):
        super().__init__(message)
        self.message = message
        self.notes = list(notes)
        self.code = code


def is_noise(name: str) -> bool:
    return name.lower().startswith(NOISE_PREFIXES)


# ---------------------------------------------------------------- stderr only
def _colour(code: str, text: str) -> str:
    try:
        tty = sys.stderr.isatty()
    except (AttributeError, ValueError):
        tty = False
    return f"\033[{code}m{text}\033[0m" if tty else text


def err(text: str) -> None:
    """An error line on stderr (red on a TTY)."""
    _PLAIN.emit(_colour("0;31", text), stream=sys.stderr)


def warn(text: str) -> None:
    """A warning line on stderr (yellow on a TTY)."""
    _PLAIN.emit(_colour("0;33", text), stream=sys.stderr)


def say(text: str) -> None:
    """A plain diagnostic line on stderr."""
    _PLAIN.emit(text, stream=sys.stderr)


def report(exc: SecretError) -> None:
    """Print a :class:`SecretError` the way the shell tools did."""
    err(exc.message)
    for note in exc.notes:
        if isinstance(note, tuple):
            level, text = note
            {"err": err, "warn": warn}.get(level, say)(text)
        else:
            say(note)


# ------------------------------------------------------------------ plaintext
def wipe(path: "str | os.PathLike[str]") -> None:
    """Remove a plaintext file, overwriting it first.

    GNU ``shred -u`` where available (the path is the only argument; no
    secret ever reaches argv), otherwise an in-place zero overwrite plus
    unlink.
    """
    p = Path(path)
    if not p.exists() and not p.is_symlink():
        return
    if p.is_symlink() or not p.is_file():
        p.unlink(missing_ok=True)
        return
    shred = shutil.which("shred")
    if shred:
        subprocess.run(
            [shred, "-u", "--", str(p)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    if p.exists():
        try:
            size = p.stat().st_size
            with open(p, "r+b", buffering=0) as fh:
                fh.write(b"\0" * size)
                os.fsync(fh.fileno())
        except OSError:
            pass
        p.unlink(missing_ok=True)


def file_size(path: "str | os.PathLike[str]") -> int:
    return os.stat(path).st_size


def copy_stream(src: "str | os.PathLike[str]", dst, chunk: int = 65536) -> None:
    """Copy a file's exact bytes into a binary stream (no newline added)."""
    with open(src, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            dst.write(block)
    dst.flush()


# -------------------------------------------------------------------- quoting
_BACKSLASH = set(" !\"$&'()*,;<>?[\\]^`{|}")
_ANSI = {
    7: "\\a",
    8: "\\b",
    9: "\\t",
    10: "\\n",
    11: "\\v",
    12: "\\f",
    13: "\\r",
    27: "\\E",
}


def bash_quote(text: str) -> str:
    """Quote ``text`` exactly as bash's ``printf %q`` does (bash 5.x).

    Kept byte-compatible with the shell tool's ``shred -u -- %q`` hint, so
    a reader can paste the line back into bash whatever the file is called.
    """
    if text == "":
        return "''"
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        out = []
        for c in text:
            o = ord(c)
            if o in _ANSI:
                out.append(_ANSI[o])
            elif o < 32 or o == 127:
                out.append(f"\\{o:03o}")
            elif c in ("'", "\\"):
                out.append("\\" + c)
            else:
                out.append(c)
        return "$'" + "".join(out) + "'"
    out = []
    for i, c in enumerate(text):
        if c in _BACKSLASH or (i == 0 and c in "~#"):
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def first_line(path: "str | os.PathLike[str]") -> str:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.readline().rstrip("\n")
    except OSError:
        return ""


def nonempty(items: Iterable[Optional[str]]) -> list:
    return [i for i in items if i]


# EOF
