#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_cli.py

"""``scitex-security credentials``: status, check, add, approve, put, remove,
install-bundle, rotate, tidy-history, migrate-layout."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import click

from .._config import config_section, load_config
from .._rotate import _common
from ._cli_add import add_cmd, install_bundle_cmd
from ._cli_common import _CONFIG, _PlainChannel, _settings


@click.group("credentials")
def credentials_group() -> None:
    """The signed credential store: audit (status, check) and changes.

    Changes: add (a new entry), approve and put (a new value), remove,
    rotate (a shell payload), install-bundle (finish after a failed host).
    """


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
        click.echo(
            json.dumps(
                {
                    "trust_link": {"path": str(trust_link()), "state": link},
                    "rows": [r.as_dict() for r in rows],
                },
                indent=2,
            )
        )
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
@click.option(
    "--value-stdin",
    is_flag=True,
    help="Test the value on stdin instead of the stored one (before putting it).",
)
@_CONFIG
def check_cmd(payload, protocol, user, value_stdin, config_path) -> None:
    """Log in with a stored mailbox credential and log out; send nothing.

    Prints OK or AUTH-FAIL per protocol, never the value. The value comes
    from the root-installed verifier (manifest-approved ciphertext only).
    Servers come from the `credentials_check` config section
    (imap_host, imap_port, smtp_host, smtp_port).

    \b
    Example:
      $ scitex-security credentials check agent@example.org.gpg
    """
    from ._check import AUTH_FAIL, OK

    cfg = _settings(config_path)
    servers = config_section(load_config(config_path), "credentials_check")
    login = user or (payload[:-4] if payload.endswith(".gpg") else payload)
    if value_stdin:
        from ._mutate import read_value_stdin

        try:
            value = read_value_stdin(click.get_binary_stream("stdin"))
        except _common.Abort as exc:
            raise click.ClickException(str(exc)) from None
    else:
        value = _verified_value(cfg, payload)
    results = []
    _run_checks(results, servers, protocol, login, value)
    value = None
    for r in results:
        click.echo(r.line())
    if any(r.result == AUTH_FAIL for r in results):
        raise SystemExit(1)
    if any(r.result != OK for r in results):
        raise SystemExit(2)


def _verified_value(cfg, payload):
    from .._rotate._crypto import expand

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
    return value


def _run_checks(results, servers, protocol, login, value):
    from ._check import check_imap, check_smtp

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


@credentials_group.command("put")
@click.argument("payloads", nargs=-1, required=True)
@click.option(
    "--value-stdin",
    is_flag=True,
    help="Read the value of ONE payload from stdin instead of asking for it.",
)
@click.option(
    "--reference",
    default=None,
    metavar="PAYLOAD",
    help="Compare recipients with this entry (needed to put the configured reference payload itself).",
)
@click.option(
    "--without",
    multiple=True,
    metavar="HOST",
    help="Do not contact this host, e.g. a laptop that is off (repeatable; typed values only).",
)
@click.option(
    "--no-check", is_flag=True, help="Do not test typed values at the mail server."
)
@click.option("--dry-run", is_flag=True, help="Encrypt and check; sign nothing.")
@click.option(
    "--yes", is_flag=True, help="With --value-stdin: skip the typed 'install' (logged)."
)
@_CONFIG
def put_cmd(
    payloads, value_stdin, reference, without, no_check, dry_run, yes, config_path
) -> None:
    """Encrypt new values for PAYLOADS to the fleet and approve them fleet-wide.

    Without --value-stdin each value is typed twice on the terminal, hidden,
    and tested at the mail server (login and logout, nothing sent); then
    'install' is typed once for the whole list.

    \b
    Example:
      $ scitex-security credentials put owner@example.org.gpg info@example.org.gpg
      $ ... | scitex-security credentials put owner@example.org.gpg --value-stdin --dry-run
    """
    from ._mutate import put_value, read_value_stdin
    from ._put_many import put_values, usable_names

    if value_stdin and len(payloads) != 1:
        raise click.UsageError("--value-stdin carries the value of exactly one PAYLOAD")
    if value_stdin and (no_check or without):
        raise click.UsageError("--no-check and --without are for typed values only")
    if yes and not value_stdin:
        raise click.UsageError("--yes needs --value-stdin; 'install' is typed here")
    cfg = _settings(config_path)
    check = None if value_stdin or no_check else _mail_check(config_path)
    _common.CHANNEL = _PlainChannel()
    value = None
    try:
        if value_stdin:
            value = read_value_stdin(click.get_binary_stream("stdin"))
            cfg = usable_names(cfg, payloads, reference)
            status = put_value(cfg, payloads[0], value, dry_run=dry_run, yes=yes)
        else:
            status = put_values(
                cfg,
                payloads,
                check=check,
                reference=reference,
                without=without,
                dry_run=dry_run,
            )
    except _common.Abort as exc:
        click.echo(f"ABORT: {exc}", err=True)
        raise SystemExit(2) from None
    finally:
        value = None
    raise SystemExit(status)


def _mail_check(config_path):
    """``(payload, value) -> results`` at the servers of ``credentials_check``."""
    servers = config_section(load_config(config_path), "credentials_check")

    def check(payload, value):
        results = []
        login = payload[:-4] if payload.endswith(".gpg") else payload
        _run_checks(results, servers, "imap", login, value)
        return results

    return check


@credentials_group.command("remove")
@click.argument("payloads", nargs=-1, required=True)
@click.option("--dry-run", is_flag=True, help="Build the manifest; sign nothing.")
@click.option("--yes", is_flag=True, help="Skip the typed 'install' (logged).")
@_CONFIG
def remove_cmd(payloads, dry_run, yes, config_path) -> None:
    """Remove PAYLOADS from the signed manifest on every host (provider accounts untouched).

    \b
    Example:
      $ scitex-security credentials remove old@example.org.gpg --dry-run
    """
    from ._mutate import remove_payloads

    cfg = _settings(config_path)
    _common.CHANNEL = _PlainChannel()
    try:
        status = remove_payloads(cfg, payloads, dry_run=dry_run, yes=yes)
    except _common.Abort as exc:
        click.echo(f"ABORT: {exc}", err=True)
        raise SystemExit(2) from None
    raise SystemExit(status)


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
        )
    except _common.Abort as exc:
        click.echo(f"ABORT: {exc}", err=True)
        raise SystemExit(2) from None
    raise SystemExit(status)


credentials_group.add_command(add_cmd)
credentials_group.add_command(install_bundle_cmd)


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
