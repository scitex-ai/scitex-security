#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_ssh.py

"""SSH without a private key on the agent: short-lived user certificates.

The restricted secret is the private key of an SSH certificate authority.
For an approved grant the keeper signs the agent's THROWAWAY public key
into a certificate that carries:

* only the principals of the secret's policy (the target maps a principal
  to an account in its ``AuthorizedPrincipalsFile``, so a principal names
  one destination host and user);
* a validity of the policy's length (5 minutes by default), never past the
  end of the grant; the target's sshd rejects it afterwards, keeper or not;
* no forwarding and no pty unless the policy lists the extension, and the
  policy's source addresses when given;
* the grant id and the asker as key id, and a random serial, so the
  target's log names the grant.

The CA key never touches a disk: it goes through a pipe into a private
``ssh-agent`` that lives for one signature, and ``ssh-keygen -U`` signs
through it. Needs OpenSSH's ``ssh-keygen``, ``ssh-agent`` and ``ssh-add``.
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Iterator

from ._common import SecretError
from ._use_policy import SshCertUse

KEY_TYPES = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
)
MAX_PUBLIC_KEY = 16 * 1024
#: Certificates start this much in the past (clock skew between hosts).
BACKDATE_S = 60
_PUB_RE = re.compile(r"(\S+) ([A-Za-z0-9+/]+={0,3})(?: [^\r\n]*)?")
_KEY_ID_RE = re.compile(r"[^A-Za-z0-9._@:+ -]")


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise SecretError(f"the keeper needs OpenSSH's {name} for SSH certificates")
    return path


def check_public_key(text: str) -> str:
    """``TYPE BASE64`` of a plain public key (the comment is dropped)."""
    if not isinstance(text, str) or len(text) > MAX_PUBLIC_KEY:
        raise SecretError("public_key: give one OpenSSH public key line")
    m = _PUB_RE.fullmatch(text.strip())
    if not m or m.group(1) not in KEY_TYPES:
        raise SecretError(
            "public_key: one plain OpenSSH public key (ed25519, ecdsa or rsa); "
            "not a certificate, not a private key"
        )
    return f"{m.group(1)} {m.group(2)}"


@contextlib.contextmanager
def _agent_holding(key: bytes) -> Iterator[dict]:
    """An ``ssh-agent`` of our own, holding ``key`` (read from a pipe), for
    the length of the ``with`` block. Its socket is in a 0700 directory."""
    work = Path(
        tempfile.mkdtemp(prefix="sk-", dir="/tmp" if Path("/tmp").is_dir() else None)
    )
    sock = work / "a"
    agent = subprocess.Popen(
        [_tool("ssh-agent"), "-D", "-a", str(sock)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 10
        while not sock.exists():
            if agent.poll() is not None or time.monotonic() > deadline:
                raise SecretError("could not start a private ssh-agent")
            time.sleep(0.02)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "SSH_AUTH_SOCK": str(sock),
        }
        added = subprocess.run(
            [_tool("ssh-add"), "-q", "-t", "60", "-"],
            input=key,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )
        if added.returncode != 0:
            raise SecretError("the stored CA key is not a usable OpenSSH private key")
        yield env
    finally:
        try:
            os.killpg(agent.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            agent.wait(timeout=5)
        except subprocess.TimeoutExpired:
            agent.kill()
        shutil.rmtree(work, ignore_errors=True)


def _listed(env: dict) -> str:
    """The one public key the private agent holds."""
    listed = subprocess.run(
        [_tool("ssh-add"), "-L"], capture_output=True, env=env, timeout=15, check=False
    )
    lines = [ln for ln in listed.stdout.decode().splitlines() if ln.strip()]
    if listed.returncode != 0 or len(lines) != 1:
        raise SecretError("could not read the CA's public key")
    return check_public_key(lines[0])


def ca_public_key(key: bytes) -> str:
    """The CA's public key line (for the targets' ``TrustedUserCAKeys``)."""
    with _agent_holding(key) as env:
        return _listed(env)


def certify(
    key: bytes,
    use: SshCertUse,
    public_key: str,
    *,
    key_id: str,
    seconds: int,
) -> "tuple[str, int]":
    """Sign ``public_key`` with the CA ``key``; return (certificate line,
    serial). ``seconds`` is how long it stays valid from now."""
    public_key = check_public_key(public_key)
    if seconds < 1:
        raise SecretError("the grant ends too soon for a certificate")
    serial = secrets.randbits(62) + 1
    work = Path(tempfile.mkdtemp(prefix="sc-"))
    try:
        pub = work / "k.pub"
        pub.write_text(public_key + "\n")
        argv = [
            _tool("ssh-keygen"),
            "-q",
            "-U",
            "-s",
            str(work / "ca.pub"),
            "-I",
            _KEY_ID_RE.sub("_", key_id)[:200],
            "-n",
            ",".join(use.principals),
            "-V",
            f"-{BACKDATE_S}s:+{int(seconds)}s",
            "-z",
            str(serial),
            "-O",
            "clear",
        ]
        for ext in use.extensions:
            argv += ["-O", ext]
        if use.source_addresses:
            argv += ["-O", "source-address=" + ",".join(use.source_addresses)]
        with _agent_holding(key) as env:
            ca = _listed(env)
            (work / "ca.pub").write_text(ca + "\n")
            if public_key.split()[1] == ca.split()[1]:
                raise SecretError("public_key: that is the CA's own key")
            signed = subprocess.run(
                argv + [str(pub)],
                capture_output=True,
                env=env,
                timeout=30,
                check=False,
            )
        cert = work / "k-cert.pub"
        if signed.returncode != 0 or not cert.is_file():
            raise SecretError("ssh-keygen could not sign the public key")
        return cert.read_text().strip(), serial
    finally:
        shutil.rmtree(work, ignore_errors=True)


__all__ = ["ca_public_key", "certify", "check_public_key"]

# EOF
