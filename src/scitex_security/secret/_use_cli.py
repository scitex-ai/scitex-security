#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_cli.py

"""``scitex-security secret {exec-http,login-ssh,sign-ssh-key,serve-proxy}``: use a
restricted secret through the keeper without receiving it.

Same contract as the rest of ``secret``: stdout is the payload (a response
body, a certificate, a base URL), diagnostics go to stderr. Without an
approved grant each command exits 3 and says how to ask for one.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click

from .._config import ConfigError
from ._common import SecretError, err, report, say, warn

_AGENT_HELP = (
    "Who is asking (default: $SCITEX_SECURITY_AGENT_ID, then $SCITEX_CARDS_AGENT_ID)."
)


def _fail(exc: Exception) -> None:
    if isinstance(exc, SecretError):
        report(exc)
        sys.exit(exc.code)
    err(f"scitex-security secret: ERROR: {exc}")
    sys.exit(1)


# ---------------------------------------------------------------------- http
@click.command("exec-http")
@click.argument("name")
@click.argument("method")
@click.argument("path")
@click.option(
    "-H",
    "--header",
    "headers",
    multiple=True,
    metavar="'Name: value'",
    help="Request header (repeatable). The credential header is the keeper's.",
)
@click.option(
    "--data-file",
    type=click.Path(dir_okay=False, allow_dash=True),
    default=None,
    help="Request body from a file ('-' = stdin).",
)
@click.option(
    "--include", is_flag=True, help="Print the status line and headers to stderr."
)
@click.option(
    "--fail", "fail_status", is_flag=True, help="Exit 1 on HTTP status 400 or above."
)
@click.option("--agent", default=None, help=_AGENT_HELP)
@click.option("--grant-id", help="Exact ID for one bound operation.")
@click.option("--reason", help="Approved purpose for a bound operation.")
def http_cmd(
    name,
    method,
    path,
    headers,
    data_file,
    include,
    fail_status,
    agent,
    grant_id,
    reason,
) -> None:
    """Send one HTTP request; the keeper adds the credential.

    PATH is relative to the upstream fixed when the secret was stored and
    must be on its allow-list; it may carry ?query. The response body goes
    to stdout; the credential never reaches this process.

    \b
    Example:
      $ scitex-security secret request cf-dns --reason "update the staging record" --ttl 30m
      $ scitex-security secret exec-http cf-dns GET '/zones?name=example.org'
      $ scitex-security secret exec-http cf-dns PATCH /zones/Z1/dns_records/R1 \\
            -H 'Content-Type: application/json' --data-file record.json
    """
    from ._use_client import http

    try:
        pairs = []
        for h in headers:
            key, sep, value = h.partition(":")
            if not sep:
                raise SecretError(f"bad header {h!r}: use 'Name: value'", code=2)
            pairs.append((key.strip(), value.strip()))
        body = b""
        if data_file == "-":
            body = sys.stdin.buffer.read(1024 * 1024 + 1)
        elif data_file:
            body = Path(data_file).read_bytes()
        r = http(
            name,
            method,
            path,
            headers=pairs,
            body=body,
            agent=agent,
            grant_id=grant_id,
            reason=reason,
        )
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if include:
        say(f"HTTP {r.status} {r.reason}")
        for k, v in r.headers:
            say(f"{k}: {v}")
    if r.response_mode == "status":
        warn("this secret returns only the status and headers (policy response mode)")
    if r.dropped_headers:
        warn(f"not passed on by the keeper: {', '.join(r.dropped_headers)}")
    sys.stdout.buffer.write(r.body)
    sys.stdout.buffer.flush()
    if fail_status and r.status >= 400:
        err(f"HTTP {r.status} {r.reason}")
        sys.exit(1)


# ----------------------------------------------------------------------- ssh
@click.command(
    "login-ssh",
    context_settings={"ignore_unknown_options": True, "allow_interspersed_args": False},
)
@click.argument("name")
@click.argument("ssh_args", nargs=-1, type=click.UNPROCESSED, required=True)
@click.option("--agent", default=None, help=_AGENT_HELP)
def ssh_cmd(name, ssh_args, agent) -> None:
    """Run ssh with a throwaway key and a certificate from the keeper.

    The keeper signs a fresh key for the principals fixed when its CA was
    stored, valid for minutes and never past the grant. The key and the
    certificate are deleted when ssh exits. Exits with ssh's status.

    \b
    Example:
      $ scitex-security secret login-ssh deploy-staging -- deploy@staging.example.org uptime
    """
    from ._use_client import ssh

    args = list(ssh_args)
    if args and args[0] == "--":
        args = args[1:]
    try:
        done = ssh(name, args, agent=agent)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    sys.exit(done.returncode)


@click.command("sign-ssh-key")
@click.argument("name")
@click.argument("public_key", type=click.Path(exists=True, dir_okay=False))
@click.option("--agent", default=None, help=_AGENT_HELP)
def ssh_certify_cmd(name, public_key, agent) -> None:
    """Print a short-lived certificate for your own public key.

    For tools that manage their own keys: save the line as KEY-cert.pub
    next to the key, and ssh uses it.

    \b
    Example:
      $ scitex-security secret sign-ssh-key deploy-staging ~/.ssh/tmp_ed25519.pub > ~/.ssh/tmp_ed25519-cert.pub
    """
    from ._use_client import ssh_certificate

    try:
        answer = ssh_certificate(name, Path(public_key).read_text(), agent)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    say(f"valid until {answer['valid_before']} for {', '.join(answer['principals'])}")
    click.echo(answer["certificate"])


# --------------------------------------------------------------- serve-proxy
@click.command("serve-proxy")
@click.argument("name")
@click.option(
    "--tcp",
    is_flag=True,
    help="Serve on 127.0.0.1 (random port) instead of a Unix socket; every "
    "request must then carry the key header from the printed key file.",
)
@click.option("--agent", default=None, help=_AGENT_HELP)
def serve_proxy_cmd(name, tcp, agent) -> None:
    """Serve a local endpoint that forwards every request through the keeper.

    Default: a Unix socket in a new 0700 directory, answering only your own
    Unix user (checked by the kernel). stdout is the socket path. With
    --tcp, stdout is the base URL and the key file's path; send the file as
    a header (curl -H @FILE), never put the key on a command line. Stops on
    Ctrl-C or SIGTERM.

    \b
    Example:
      $ SOCK=$(scitex-security secret serve-proxy cf-dns &)   # or read its first line
      $ curl --unix-socket "$SOCK" http://local/zones
      $ scitex-security secret serve-proxy cf-dns --tcp       # prints URL, then key file
      $ curl -H @"$KEYFILE" http://127.0.0.1:PORT/zones
    """
    from ._use_proxy import serve

    def ready(where: str, directory) -> None:
        click.echo(where)
        if tcp:
            click.echo(str(directory / "key"))
        sys.stdout.flush()
        say(f"forwarding -> keeper ({name}); Ctrl-C stops")

    try:
        serve(name, agent, tcp, ready)
    except KeyboardInterrupt:
        pass
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)


# ------------------------------------------------------------ fetch-ssh-krl
@click.command("fetch-ssh-krl")
@click.argument("name")
@click.option("--agent", default=None, help=_AGENT_HELP)
def fetch_krl_cmd(name, agent) -> None:
    """Print the revocation list (KRL) of certificates from revoked grants.

    Operator, on the keeper. Revoking a grant stops NEW certificates; one
    already issued works until it expires unless the targets load this list
    (sshd_config: RevokedKeys FILE). stdout is the binary KRL.

    \b
    Example:
      $ scitex-security secret fetch-ssh-krl deploy-staging > revoked.krl
    """
    import base64

    from ._use_client import call

    try:
        if sys.stdout.isatty():
            raise SecretError("the KRL is binary: redirect stdout to a file", code=2)
        answer = call("ssh.krl", agent, name=name)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    say(f"{len(answer['serials'])} revoked certificate serial(s)")
    sys.stdout.buffer.write(base64.b64decode(answer["krl_b64"]))
    sys.stdout.buffer.flush()


@click.command("exec-script")
@click.argument("name")
@click.option("--grant-id", required=True)
@click.option("--script-sha", required=True)
@click.option("--reason", required=True)
@click.option("--agent", default=None, help=_AGENT_HELP)
def script_cmd(name, grant_id, script_sha, reason, agent):
    """Start the reviewed script with RUN on its dedicated relay.

    \b
    Example:
      $ scitex-security secret exec-script github-admin-example --grant-id ID \\
          --script-sha DIGEST --reason "Run the reviewed change"
    """
    from ._use_client import call

    try:
        result = call(
            "script.bound",
            agent,
            name=name,
            grant_id=grant_id,
            script_sha=script_sha,
            reason=reason,
        )
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    sys.exit(result["status"])


def register(group: click.Group) -> None:
    group.add_command(script_cmd)
    for command in (http_cmd, ssh_cmd, ssh_certify_cmd, serve_proxy_cmd, fetch_krl_cmd):
        group.add_command(command)


__all__ = ["register"]

# EOF
