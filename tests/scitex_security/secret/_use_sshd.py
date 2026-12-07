"""A REAL OpenSSH server for the SSH certificate tests.

``sshd`` runs unprivileged as this test's own user on a free loopback port,
with no authorized keys at all: the ONLY way in is a user certificate from
the trusted CA naming a principal listed in its principals file. That is
the target configuration section 10.1 of the design asks for
(``TrustedUserCAKeys`` + ``AuthorizedPrincipalsFile``).

Imported by the test modules (not a conftest.py, like _grant_fixtures).
"""

from __future__ import annotations

import os
import pwd
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

ME = pwd.getpwuid(os.getuid()).pw_name
SSHD = shutil.which("sshd") or "/usr/sbin/sshd"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def new_key(path: Path, comment: str = "k") -> Path:
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return path


class Sshd:
    def __init__(
        self, ca_public: str, principals, source: str = "127.0.0.1", krl: bool = False
    ):
        # Short directory: sshd and ssh refuse overlong socket/key paths.
        self.dir = Path(tempfile.mkdtemp(prefix="sd-", dir="/tmp"))
        new_key(self.dir / "hostkey", "host")
        (self.dir / "ca.pub").write_text(ca_public.strip() + "\n")
        (self.dir / "principals").write_text("".join(f"{p}\n" for p in principals))
        self.port = _free_port()
        #: The key revocation list sshd reads at every login (when ``krl``).
        self.krl = self.dir / "revoked.krl"
        if krl:
            subprocess.run(
                ["ssh-keygen", "-q", "-k", "-f", str(self.krl)],
                check=True,
                capture_output=True,
                timeout=30,
            )
        (self.dir / "cfg").write_text(
            f"Port {self.port}\n"
            f"ListenAddress {source}\n"
            f"HostKey {self.dir}/hostkey\n"
            f"PidFile {self.dir}/pid\n"
            "AuthorizedKeysFile none\n"
            f"TrustedUserCAKeys {self.dir}/ca.pub\n"
            f"AuthorizedPrincipalsFile {self.dir}/principals\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            "UsePAM no\n"
            "StrictModes no\n"
            "LogLevel VERBOSE\n" + (f"RevokedKeys {self.krl}\n" if krl else "")
        )
        (self.dir / "known_hosts").write_text(
            f"[127.0.0.1]:{self.port} "
            + (self.dir / "hostkey.pub").read_text().split(" ", 2)[0]
            + " "
            + (self.dir / "hostkey.pub").read_text().split(" ", 2)[1]
            + "\n"
        )
        self.log = self.dir / "log"
        self.proc = subprocess.Popen(
            [SSHD, "-D", "-e", "-f", str(self.dir / "cfg")],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=open(self.log, "wb"),
        )
        deadline = time.monotonic() + 15
        while b"Server listening" not in self.log.read_bytes():
            if self.proc.poll() is not None or time.monotonic() > deadline:
                text = self.log.read_text(errors="replace")[-400:]
                self.stop()
                raise RuntimeError(f"sshd did not start: {text}")
            time.sleep(0.05)

    def args(self, *command: str) -> list:
        """ssh arguments (after the identity options) to run ``command``."""
        return [
            "-F", "/dev/null", "-p", str(self.port),
            "-o", f"UserKnownHostsFile={self.dir}/known_hosts",
            "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            f"{ME}@127.0.0.1", *command,
        ]  # fmt: skip

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


@pytest.fixture
def start_sshd():
    if not Path(SSHD).exists() or shutil.which("ssh-keygen") is None:
        pytest.skip("OpenSSH (sshd, ssh-keygen) is not installed")
    started = []

    def start(ca_public: str, principals, **kw) -> Sshd:
        started.append(Sshd(ca_public, principals, **kw))
        return started[-1]

    yield start
    for s in started:
        s.stop()
