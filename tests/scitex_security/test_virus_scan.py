"""Files are sent to a clamd as its protocol asks, and never called clean unscanned.

The server here speaks clamd's INSTREAM protocol on this machine; the real one
is asked too when ``SCITEX_SECURITY_CLAMD`` names it.
"""

import os
import socket
import struct
import threading

import pytest

from scitex_security.virus_scan import (
    ENV,
    ScanUnavailable,
    scan_bytes,
    scan_file,
    signatures,
)

# The harmless test file every scanner knows, put together at run time.
EICAR = ("X5O!P%@AP[4" + "\\PZX54(P^)7CC)7}$EICAR" + "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()


class Clamd:
    """One clamd on this machine that finds EICAR and refuses over *limit* bytes."""

    def __init__(self, limit=1_000_000, silent=False):
        self.limit, self.silent, self.seen = limit, silent, b""
        self.link = socket.create_server(("127.0.0.1", 0))
        self.address = f"127.0.0.1:{self.link.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                peer, _ = self.link.accept()
            except OSError:
                return
            with peer, peer.makefile("rb") as sent:
                command = b""
                while not command.endswith(b"\0"):
                    command += sent.read(1)
                if self.silent:
                    continue
                if command == b"zVERSION\0":
                    peer.sendall(b"ClamAV 1.4.2/27400/Tue Dec 22\0")
                    continue
                data = b""
                while size := struct.unpack("!I", sent.read(4))[0]:
                    data += sent.read(size)
                self.seen = data
                if len(data) > self.limit:
                    peer.sendall(b"INSTREAM size limit exceeded. ERROR\0")
                elif EICAR in data:
                    peer.sendall(b"stream: Eicar-Test-Signature FOUND\0")
                else:
                    peer.sendall(b"stream: OK\0")


@pytest.fixture
def clamd():
    server = Clamd()
    yield server
    server.link.close()


def test_an_ordinary_file_is_clean(clamd, tmp_path):
    # Arrange
    path = tmp_path / "data.csv"
    path.write_bytes(b"a,b\n1,2\n" * 50_000)
    # Act
    result = scan_file(path, server=clamd.address)
    # Assert
    assert (result.clean, clamd.seen == path.read_bytes()) == (True, True)


def test_malware_is_named(clamd):
    # Arrange
    # Act
    result = scan_bytes(b"x" * 300_000 + EICAR, server=clamd.address)
    # Assert
    assert (result.clean, result.name) == (False, "Eicar-Test-Signature")


def test_an_empty_file_is_clean(clamd):
    # Arrange
    # Act
    result = scan_bytes(b"", server=clamd.address)
    # Assert
    assert result.clean is True


def test_a_file_too_large_for_the_server_is_not_called_clean():
    # Arrange
    server = Clamd(limit=10)
    # Act
    # Assert
    with pytest.raises(ScanUnavailable, match="size limit"):
        scan_bytes(b"x" * 20, server=server.address)


def test_no_answer_is_not_called_clean():
    # Arrange
    server = Clamd(silent=True)
    # Act
    # Assert
    with pytest.raises(ScanUnavailable):
        scan_bytes(b"x", server=server.address)


@pytest.mark.parametrize("server", ["127.0.0.1:1", "nonsense", "/no/such/socket"])
def test_a_server_that_is_not_there_is_not_called_clean(server):
    # Arrange
    # Act
    # Assert
    with pytest.raises(ScanUnavailable):
        scan_bytes(b"x", server=server, seconds=2)


def test_a_link_is_not_followed(clamd, tmp_path):
    # Arrange
    (tmp_path / "real").write_text("x")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    # Act
    # Assert
    with pytest.raises(ScanUnavailable):
        scan_file(tmp_path / "link", server=clamd.address)


def test_the_age_of_the_signatures_can_be_asked(clamd):
    # Arrange
    # Act
    told = signatures(server=clamd.address)
    # Assert
    assert told.startswith("ClamAV 1.4.2/27400")


@pytest.mark.skipif(not os.environ.get(ENV), reason=f"{ENV} names no real clamd")
@pytest.mark.parametrize("data, clean", [(b"hello", True), (EICAR, False)])
def test_a_real_clamd_agrees(data, clean):
    # Arrange
    # Act
    result = scan_bytes(data)
    # Assert
    assert result.clean is clean
