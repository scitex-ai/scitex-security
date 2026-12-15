"""A REAL keeper process for the socket and relay tests (imported by the
test modules; not a conftest.py, see _secret_fixtures).

The keeper holds the keeper keyring; clients run the real CLI with the
AGENT keyring, which has no restricted key. The operator's mail is the
command channel's helper program.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from _grant_fixtures import SECRET


class Keeper:
    def __init__(self, ge, *extra):
        self.ge = ge
        # A Unix socket path is limited to ~108 bytes; pytest's tmp_path can
        # be longer than that, so the socket gets a short directory of its own.
        self.sockdir = Path(tempfile.mkdtemp(prefix="sg-", dir="/tmp"))
        self.sock = self.sockdir / "k.sock"
        self.log = open(ge.root / "keeper.log", "wb")
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "scitex_security",
                "secret",
                "serve-grants",
                "--socket",
                str(self.sock),
                *extra,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=self.log,
            env=ge.env(ge.keeper_home, agent="keeper"),
            cwd=str(ge.root),
        )
        deadline = time.monotonic() + 30
        while not self.sock.exists():
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.stop()
                log = (ge.root / "keeper.log").read_text(errors="replace")
                raise RuntimeError(f"keeper did not start: {log[-400:]}")
            time.sleep(0.05)
        self.agent_env = ge.env(ge.agent_home, agent="agent-a", socket=self.sock)

    def agent(self, *args, data: bytes = b"", agent: str = "agent-a"):
        env = dict(self.agent_env, SCITEX_SECURITY_AGENT_ID=agent)
        return self.ge.cli(*args, env=env, data=data)

    def store(self, name="tmp-token.gpg", *extra):
        return self.agent("encrypt", "--restricted", "-t", name, *extra, data=SECRET)

    def approve(self, index: int = 0) -> None:
        notice = self.ge.asked()[index]
        self.ge.answer(notice, f"OK {self.ge.code_in(notice)}")

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()
        shutil.rmtree(self.sockdir, ignore_errors=True)


@pytest.fixture
def start_keeper(ge):
    started = []

    def start(*extra) -> Keeper:
        started.append(Keeper(ge, *extra))
        return started[-1]

    yield start
    for k in started:
        k.stop()


@pytest.fixture
def keeper(start_keeper):
    return start_keeper()
