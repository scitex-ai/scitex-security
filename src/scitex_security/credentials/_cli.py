#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_cli.py

"""``scitex-security credentials {status,check,approve,rotate,migrate-layout}``."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Optional

import click

from .._config import ConfigError, config_section, load_config
from .._rotate import _common


class _PlainChannel(_common.Channel):
    """Print ``say`` events as plain lines (the rotate worker speaks JSON to its launcher)."""

    def emit(self, event, **fields):  # noqa: D401
        click.echo(fields.get("text") or fields.get("message") or event)


def _settings(config_path: Optional[str]):
    from .._rotate._launch import RotationConfigError, load_rotate_settings

    try:
        return load_rotate_settings(config_path)
    except (RotationConfigError, ConfigError) as exc:
        raise click.ClickException(str(exc)) from None


_CONFIG = click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="scitex-security config.yaml (overrides the config chain).",
)


@click.group("credentials")
def credentials_group() -> None:
    """Audit (status, check) and rotation (approve, rotate) of the signed credential store."""


@credentials_group.command("status")
@click.argument("names", nargs=-1)
@click.option(
    "--hosts", "all_hosts", is_flag=True, help="Also ask every configured host (ssh)."
)
@click.option("--json", "as_json", is_flag=True, help="Output as structured JSON")
@_CONFIG
def status_cmd(names, all_hosts, as_json, config_path) -> None:
    """Store copy vs installed manifest vs committed copy, by hash only.

    \b
    Example:
      $ scitex-security credentials status agent@example.org.gpg --hosts
    """
    from .._rotate._crypto import expand
    from .._rotate._install import _exec, shell_path
    from ._status import local_status, parse_probe, remote_probe

    cfg = _settings(config_path)
    rows = local_status(
        cfg.trust_dir, expand(cfg.payload_dir), names or None, host="local"
    )
    if all_hosts:
        wanted = [r.payload for r in rows]
        for host in cfg.hosts:
            cmd = remote_probe(cfg.trust_dir, shell_path(cfg.payload_dir), wanted)
            try:
                proc = _exec(cfg, host, cmd)
                rows += parse_probe(host, proc.stdout.decode(errors="replace"), wanted)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                click.echo(f"{host}: unreachable ({type(exc).__name__})", err=True)
    from ._layout import trust_link, trust_link_state

    link = trust_link_state(cfg.trust_dir)
    if as_json:
        click.echo(json.dumps({"trust_link": {"path": str(trust_link()), "state": link},
                               "rows": [r.as_dict() for r in rows]}, indent=2))
        return
    click.echo(f"trust link {trust_link()} -> {cfg.trust_dir}: {link}")
    for r in rows:
        click.echo(
            f"{r.host:20} {r.payload:42} {r.kind:13} approved={r.approved} "
            f"store={r.store} [{r.store_state}] committed=[{r.committed_state}]"
        )
    if any(r.store_state != "ok" for r in rows):
        raise SystemExit(1)


@credentials_group.command("check")
@click.argument("payload")
@click.option(
    "--protocol",
    type=click.Choice(["imap", "smtp", "both"]),
    default="both",
    show_default=True,
)
@click.option(
    "--user", default=None, help="Login name (default: PAYLOAD without .gpg)."
)
@_CONFIG
def check_cmd(payload, protocol, user, config_path) -> None:
    """Log in with a stored mailbox credential and log out; send nothing.

    Prints OK or AUTH-FAIL per protocol, never the value. The value comes
    from the root-installed verifier (manifest-approved ciphertext only).
    Servers come from the `credentials_check` config section
    (imap_host, imap_port, smtp_host, smtp_port).

    \b
    Example:
      $ scitex-security credentials check agent@example.org.gpg
    """
    from .._rotate._crypto import expand
    from ._check import AUTH_FAIL, OK, check_imap, check_smtp

    cfg = _settings(config_path)
    servers = config_section(load_config(config_path), "credentials_check")
    login = user or (payload[:-4] if payload.endswith(".gpg") else payload)
    proc = subprocess.run(
        [
            cfg.python,
            "-I",
            cfg.verifier,
            payload,
            str(expand(cfg.payload_dir) / payload),
        ],
        capture_output=True,
        timeout=60,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(Path.home())},
    )
    if proc.returncode:
        click.echo(f"{payload}: VERIFY-FAIL (the verifier refused the ciphertext)")
        raise SystemExit(2)
    try:
        value = proc.stdout.decode("utf-8").rstrip("\n")
    except UnicodeDecodeError:
        click.echo(f"{payload}: VERIFY-FAIL (value is not UTF-8)")
        raise SystemExit(2) from None
    del proc
    results = []
    if protocol in ("imap", "both"):
        host = servers.get("imap_host")
        if not host:
            raise click.ClickException("credentials_check.imap_host is not configured")
        results.append(
            check_imap(str(host), int(servers.get("imap_port", 993)), login, value)
        )
    if protocol in ("smtp", "both"):
        host = servers.get("smtp_host")
        if not host:
            raise click.ClickException("credentials_check.smtp_host is not configured")
        results.append(
            check_smtp(str(host), int(servers.get("smtp_port", 587)), login, value)
        )
    value = None
    for r in results:
        click.echo(r.line())
    if any(r.result == AUTH_FAIL for r in results):
        raise SystemExit(1)
    if any(r.result != OK for r in results):
        raise SystemExit(2)


@credentials_group.command("approve")
@click.argument("payload")
@click.option(
    "--ciphertext",
    "ciphertext_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="The encrypted file to approve.",
)
@click.option(
    "--sha256",
    "expected_sha256",
    required=True,
    help="Its SHA-256, pinned by the operator.",
)
@click.option(
    "--dry-run", is_flag=True, help="Check and build the manifest; sign nothing."
)
@click.option(
    "--yes",
    is_flag=True,
    help="Skip the typed 'install' (the decision log records it).",
)
@_CONFIG
def approve_cmd(
    payload, ciphertext_path, expected_sha256, dry_run, yes, config_path
) -> None:
    """Approve an already-encrypted PAYLOAD fleet-wide (operator-run, on the controller).

    Checks the pinned hash, the recipients (same as the reference payload)
    and a clean decrypt; builds the installed manifest with only that hash
    replaced and a new generation; after a typed `install` (or --yes) signs
    it with the pinned issuer and installs it on every configured host.

    \b
    Example:
      $ scitex-security credentials approve owner@example.org.gpg \\
          --ciphertext ./owner@example.org.gpg --sha256 <64 hex> --dry-run
    """
    from ._approve import approve_ciphertext

    cfg = _settings(config_path)
    _common.CHANNEL = _PlainChannel()
    try:
        status = approve_ciphertext(
            cfg,
            payload,
            ciphertext_path,
            expected_sha256,
            dry_run=dry_run,
            yes=yes,
            confirm=_prompt,
        )
    except _common.Abort as exc:
        click.echo(f"ABORT: {exc}", err=True)
        raise SystemExit(2) from None
    raise SystemExit(status)


def _prompt(text: str) -> str:
    # audit-cli: interactive-ok -- the operator-required typed `install` confirmation
    return click.prompt(text, default="", show_default=False)


@credentials_group.command("rotate")
@click.argument("payload")
@click.argument("variables")
@click.option(
    "--dry-run", is_flag=True, help="Do everything up to signing; install nothing."
)
@click.option(
    "--kind", default=None, help="Value shape to require (default: inferred)."
)
@_CONFIG
@click.pass_context
def rotate_cmd(ctx, payload, variables, dry_run, kind, config_path) -> None:
    """Type a new value for VARIABLES inside the shell PAYLOAD (same as rotate-credential).

    \b
    Example:
      $ scitex-security credentials rotate bash-config-0123456789abcdef01234567.gpg GH_TOKEN --dry-run
    """
    from .._rotate._cli import rotate_credential_cmd

    ctx.invoke(
        rotate_credential_cmd,
        payload=payload,
        variables=variables,
        dry_run=dry_run,
        kind=kind,
        config_path=config_path,
    )


@credentials_group.command("tidy-history")
@click.option("--dry-run", is_flag=True, help="List what would move; change nothing.")
@_CONFIG
def tidy_history_cmd(dry_run, config_path) -> None:
    """Move legacy <file>.prev-<tag> trust backups into history/legacy-<tag>/ on every host.

    Afterwards each host must still verify the reference payload with the
    installed manifest; the manifest itself is not touched.

    \b
    Example:
      $ scitex-security credentials tidy-history --dry-run
    """
    from .._rotate._install import tidy_all

    cfg = _settings(config_path)
    if not cfg.reference_payload:
        raise click.ClickException("rotate_credential.reference_payload is required")
    _common.CHANNEL = _PlainChannel()
    results = tidy_all(cfg, cfg.reference_payload, dry_run=dry_run)
    for host, result in results.items():
        click.echo(f"{host}: {result}")
    if any(r == "FAIL" for r in results.values()):
        raise SystemExit(1)


@credentials_group.command("migrate-layout")
@click.option(
    "--dry-run",
    is_flag=True,
    required=True,
    help="Required: print the plan; nothing is moved.",
)
@click.option("--json", "as_json", is_flag=True, help="Output as structured JSON")
def migrate_layout_cmd(dry_run, as_json) -> None:
    """Map today's credential locations onto $SCITEX_SECURITY_HOME/{store,runtime}.

    \b
    Example:
      $ scitex-security credentials migrate-layout --dry-run
    """
    from dataclasses import asdict

    from ._layout import migration_plan, security_home

    plan = migration_plan()
    if as_json:
        click.echo(
            json.dumps(
                {"root": str(security_home()), "steps": [asdict(s) for s in plan]},
                indent=2,
            )
        )
        return
    click.echo(f"root: {security_home()}  (set {'SCITEX_SECURITY_HOME'} to change)")
    for s in plan:
        click.echo(f"{s.action:7} {s.source} -> {s.target}  ({s.files} files) {s.note}")
    click.echo("DRY-RUN: nothing moved.")


# EOF
