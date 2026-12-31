#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_client.py

"""The client side of agent-blind use: a few calls for agents and packages.

::

    from scitex_security.secret import use

    use.request("cf-dns", reason="update the staging A record", ttl="30m")
    r = use.http("cf-dns", "GET", "/zones", query="name=example.org")
    r.status, r.json()

    use.ssh("deploy-staging", ["deploy@staging.example.org", "uptime"])

Every call goes to the configured keeper (socket, relay, or this process
in single-user mode) exactly like ``secret request`` / ``read-granted``.
Without an approved grant a use raises :class:`NoGrantError`, whose notes
say how to ask for one. Nothing here ever holds the secret: the keeper
adds it (HTTP) or signs with it (SSH).
"""

from __future__ import annotations

import base64
import contextlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List, Mapping, Optional, Sequence, Tuple

from ._common import SecretError

#: Must match ``_grant_use.NO_GRANT`` (kept here so a client needs no keeper code).
NO_GRANT = 3


class NoGrantError(SecretError):
    """There is no approved grant for this secret and caller (yet)."""


def _keeper(agent: Optional[str]):
    from ._grant_cli import keeper

    return keeper(agent)


def call(op: str, agent: Optional[str] = None, **fields) -> dict:
    """One operation against the keeper; refusals raise :class:`SecretError`
    (:class:`NoGrantError` when a grant is missing)."""
    try:
        return _keeper(agent)(op, **fields)
    except SecretError as exc:
        if exc.code == NO_GRANT:
            raise NoGrantError(exc.message, exc.notes, exc.code) from None
        raise


# ---------------------------------------------------------------- grants
def request(name: str, reason: str, ttl: Optional[str] = None, agent=None) -> dict:
    """Ask the operator for a grant; returns the pending grant."""
    return call("request", agent, name=name, reason=reason, ttl=ttl)["grant"]


def status(agent: Optional[str] = None, include_closed: bool = False) -> list:
    """This caller's grants (what each permits is under ``use``)."""
    return call("status", agent, all=include_closed)["grants"]


def revoke(target: str, agent: Optional[str] = None) -> list:
    """Close this caller's live grants for a secret name or grant id."""
    return call("revoke", agent, target=target)["grants"]


# ------------------------------------------------------------------ http
@dataclass
class HttpResponse:
    status: int
    reason: str
    headers: List[Tuple[str, str]]
    body: bytes
    #: What the policy lets through: status, json_fields or body.
    response_mode: str = "status"
    #: Request headers the keeper did not pass on (not on its list).
    dropped_headers: List[str] = field(default_factory=list)

    def header(self, name: str) -> Optional[str]:
        low = name.lower()
        return next((v for k, v in self.headers if k.lower() == low), None)

    def json(self):
        return json.loads(self.body)


def http(
    name: str,
    method: str,
    path: str,
    *,
    query: str = "",
    headers: "Mapping[str, str] | Sequence[Tuple[str, str]] | None" = None,
    body: bytes = b"",
    grant_id: Optional[str] = None,
    reason: Optional[str] = None,
    agent: Optional[str] = None,
) -> HttpResponse:
    """Send one request through the keeper, which adds the credential.

    ``path`` is relative to the upstream fixed in the secret's policy and
    may carry ``?query``. Raises :class:`SecretError` when the keeper
    refuses (no grant, not on the allow-list, upstream failure).
    """
    if "?" in path and not query:
        path, query = path.split("?", 1)
    if isinstance(headers, Mapping):
        headers = list(headers.items())
    answer = call(
        "http.bound" if grant_id or reason else "http.forward",
        agent,
        **({"grant_id": grant_id, "reason": reason} if grant_id or reason else {}),
        name=name,
        method=method.upper(),
        path=path,
        query=query,
        headers=[list(h) for h in headers or ()],
        body_b64=base64.b64encode(bytes(body)).decode("ascii"),
    )
    return HttpResponse(
        status=int(answer["status"]),
        reason=str(answer.get("reason") or ""),
        headers=[(str(k), str(v)) for k, v in answer.get("headers") or ()],
        body=base64.b64decode(answer.get("body_b64") or ""),
        response_mode=str(answer.get("response_mode") or "status"),
        dropped_headers=list(answer.get("dropped_headers") or ()),
    )


# ------------------------------------------------------------------- ssh
def ssh_certificate(name: str, public_key: str, agent: Optional[str] = None) -> dict:
    """A short-lived certificate for ``public_key`` signed by the keeper's
    CA: ``certificate``, ``principals``, ``valid_before``, ``serial``."""
    return call("ssh.certify", agent, name=name, public_key=public_key)


@contextlib.contextmanager
def ssh_identity(name: str, agent: Optional[str] = None) -> Iterator[Tuple[Path, Path]]:
    """(key, certificate) files of a THROWAWAY key pair, certified for the
    grant; both are deleted when the block ends."""
    keygen = shutil.which("ssh-keygen")
    if keygen is None:
        raise SecretError("ssh-keygen is needed to make a throwaway key")
    work = Path(tempfile.mkdtemp(prefix="scitex-ssh-"))
    try:
        key = work / "id"
        made = subprocess.run(
            [
                keygen,
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "throwaway",
                "-f",
                str(key),
            ],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if made.returncode != 0:
            raise SecretError("could not make a throwaway SSH key")
        answer = ssh_certificate(name, (work / "id.pub").read_text(), agent)
        cert = work / "id-cert.pub"
        cert.write_text(answer["certificate"] + "\n")
        yield key, cert
    finally:
        shutil.rmtree(work, ignore_errors=True)


def ssh_command(key: Path, cert: Path, args: Sequence[str], ssh: str = "ssh") -> list:
    """The ``ssh`` command line that logs in with ``key`` + ``cert`` only."""
    return [
        ssh,
        "-i",
        str(key),
        "-o",
        f"CertificateFile={cert}",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        *args,
    ]


def ssh(
    name: str,
    args: Sequence[str],
    agent: Optional[str] = None,
    ssh_binary: str = "ssh",
    **run_kwargs,
) -> subprocess.CompletedProcess:
    """Run ``ssh ARGS`` with a fresh certificate for the grant on ``name``."""
    with ssh_identity(name, agent) as (key, cert):
        return subprocess.run(
            ssh_command(key, cert, args, ssh_binary), check=False, **run_kwargs
        )


__all__ = [
    "HttpResponse",
    "NoGrantError",
    "call",
    "http",
    "request",
    "revoke",
    "ssh",
    "ssh_certificate",
    "ssh_command",
    "ssh_identity",
    "status",
]

# EOF
