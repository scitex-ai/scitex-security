"""Ask a ClamAV server on our own network whether a file is malware.

For a host that keeps other people's files, as Hugging Face does for every file
it stores. The bytes go to the ``clamd`` named by the caller (or by
``SCITEX_SECURITY_CLAMD``, ``host:port`` or a socket's path) and nowhere else;
clamd keeps nothing. Standard library only.

A scan that did not happen is never a clean file: :func:`scan_file` and
:func:`scan_bytes` then raise :class:`ScanUnavailable`, and the caller decides
(keep the file from others, and scan again later).
"""

from __future__ import annotations

import io
import os
import re
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

__all__ = ["ENV", "ScanResult", "ScanUnavailable", "scan_bytes", "scan_file", "signatures"]

ENV = "SCITEX_SECURITY_CLAMD"
SECONDS = 60
_CHUNK = 128 * 1024
_FOUND = re.compile(r"^stream: (.+) FOUND$")


class ScanUnavailable(RuntimeError):
    """The file was not scanned; it is neither clean nor infected."""


@dataclass(frozen=True)
class ScanResult:
    """``clean``, or the name of what was found."""

    clean: bool
    name: str = ""


def _connect(server: str | None, seconds: float) -> socket.socket:
    address = server or os.environ.get(ENV, "")
    if not address:
        raise ScanUnavailable(f"no ClamAV server is named ({ENV})")
    try:
        if address.startswith("/"):
            link = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            link.settimeout(seconds)
            link.connect(address)
            return link
        host, _colon, port = address.rpartition(":")
        return socket.create_connection((host, int(port)), timeout=seconds)
    except (OSError, ValueError) as problem:
        raise ScanUnavailable(f"ClamAV does not answer: {problem}") from problem


def _answer(link: socket.socket) -> str:
    """clamd's one line; it ends with a zero byte."""
    data = b""
    while not data.endswith(b"\0"):
        part = link.recv(4096)
        if not part:
            break
        data += part
    return data.rstrip(b"\0").decode("utf-8", "replace").strip()


def _scan(stream: BinaryIO, server: str | None, seconds: float) -> ScanResult:
    with _connect(server, seconds) as link:
        try:
            link.sendall(b"zINSTREAM\0")
            try:
                while chunk := stream.read(_CHUNK):
                    link.sendall(struct.pack("!I", len(chunk)) + chunk)
                link.sendall(struct.pack("!I", 0))
            except (BrokenPipeError, ConnectionResetError):
                pass  # clamd stopped reading: its answer says why
            answer = _answer(link)
        except OSError as problem:
            raise ScanUnavailable(f"the scan broke off: {problem}") from problem
    if answer == "stream: OK":
        return ScanResult(clean=True)
    if found := _FOUND.match(answer):
        return ScanResult(clean=False, name=found[1])
    # "INSTREAM size limit exceeded. ERROR", or no answer at all.
    raise ScanUnavailable(answer or "ClamAV gave no answer")


def scan_bytes(
    data: bytes, *, server: str | None = None, seconds: float = SECONDS
) -> ScanResult:
    """Scan *data*. Raises :class:`ScanUnavailable` when it could not be scanned."""
    return _scan(io.BytesIO(data), server, seconds)


def scan_file(
    path: str | Path, *, server: str | None = None, seconds: float = SECONDS
) -> ScanResult:
    """Scan the file at *path*, read in parts. A link is not followed."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        handle = os.open(path, flags)
    except OSError as problem:
        raise ScanUnavailable(f"the file cannot be read: {problem}") from problem
    with os.fdopen(handle, "rb") as stream:
        return _scan(stream, server, seconds)


def signatures(*, server: str | None = None, seconds: float = 10) -> str:
    """The server's version and the date of its signatures, for a health page."""
    with _connect(server, seconds) as link:
        try:
            link.sendall(b"zVERSION\0")
            return _answer(link)
        except OSError as problem:
            raise ScanUnavailable(str(problem)) from problem
