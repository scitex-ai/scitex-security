"""Trusted forced-command relay. The remote caller receives only an exit status."""

import base64
import fcntl
import hashlib
import os
import stat
import subprocess
import time

from ._common import SecretError

_LIMIT = 1024 * 1024
# From linux/fcntl.h, the same on every architecture. Some Python builds leave these
# names out of the fcntl module.
_ADD_SEALS, _GET_SEALS = 1033, 1034
_ALL_SEALS = 0x1 | 0x2 | 0x4 | 0x8  # seal, shrink, grow, write


def _seal(fd):
    """Nobody can change the bytes any more, not even through this descriptor."""
    fcntl.fcntl(fd, _ADD_SEALS, _ALL_SEALS)
    if fcntl.fcntl(fd, _GET_SEALS) & _ALL_SEALS != _ALL_SEALS:
        raise SecretError("cannot freeze the reviewed script")


def _snapshot(path, digest):
    if not os.path.isabs(path):
        raise SecretError("absolute managed script required")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise SecretError("regular script required")
            content = source.read(_LIMIT + 1)
    except OSError:
        raise SecretError("cannot read managed script") from None
    if not content or len(content) > _LIMIT or b"\0" in content:
        raise SecretError("invalid script size or format")
    if hashlib.sha256(content).hexdigest() != digest:
        raise SecretError("script digest mismatch")
    return content


def run_reviewed(path, request, claim):
    """Freeze the verified bytes before spending an approval on the local socket."""
    digest = request.get("script_sha")
    if set(request) - {
        "v",
        "op",
        "name",
        "agent",
        "client",
        "fixed_agent",
        "grant_id",
        "script_sha",
        "reason",
    }:
        raise SecretError("only the fixed RUN argument is allowed")
    content = _snapshot(path, digest)
    fd = os.memfd_create("reviewed", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        if os.write(fd, content) != len(content):
            raise SecretError("incomplete script snapshot")
        _seal(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        receipt = claim()
        if receipt.get("script_sha") != digest:
            raise SecretError("approval digest mismatch")
        value = base64.b64decode(receipt["relay_only"], validate=True).rstrip(b"\r\n")
        if not value or any(c in value for c in (b"\0", b"\r", b"\n")):
            raise SecretError("expected a single line credential")
        if not time.time() < receipt["expires"]:
            raise SecretError("approval expired before start")
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", f"/proc/self/fd/{fd}", "RUN"],
            env={b"PATH": b"/usr/bin:/bin", b"GH_TOKEN": value},
            cwd="/",
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return result.returncode if result.returncode >= 0 else 128 - result.returncode
    except (KeyError, TypeError, ValueError, OSError):
        raise SecretError("script preparation or start failed") from None
    finally:
        os.close(fd)
