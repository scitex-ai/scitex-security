#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_cli_add.py

"""``credentials add`` and ``credentials install-bundle``."""

from __future__ import annotations

import click

from .._rotate import _common
from ._cli_common import _CONFIG, _PlainChannel, _settings


@click.command("add")
@click.argument("payload")
@click.option(
    "--ciphertext",
    "ciphertext_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="The encrypted file to add.",
)
@click.option(
    "--sha256",
    "expected_sha256",
    required=True,
    help="Its SHA-256, pinned by the operator.",
)
@click.option(
    "--kind",
    default="secret_value",
    show_default=True,
    help="Entry kind, one of approvable_kinds; never shell_config.",
)
@click.option(
    "--dry-run", is_flag=True, help="Check and build the manifest; sign nothing."
)
@_CONFIG
def add_cmd(
    payload, ciphertext_path, expected_sha256, kind, dry_run, config_path
) -> None:
    """Add a NEW already-encrypted PAYLOAD to the signed manifest (operator-run, controller only).

    Checks the pinned hash, the recipients (same as the reference payload)
    and a clean decrypt; builds the installed manifest plus exactly this one
    new entry and a new generation; after `install`, typed on the terminal
    (there is no --yes, and piped input is refused), signs it with the
    pinned issuer and installs it on every configured host, each of which
    re-checks the single-entry change. If a host fails, install-bundle
    finishes the work.

    \b
    Example:
      $ scitex-security credentials add backup-repo.gpg \\
          --ciphertext ./backup-repo.gpg --sha256 <64 hex> --dry-run
    """
    from ._add import add_ciphertext

    cfg = _settings(config_path)
    _common.CHANNEL = _PlainChannel()
    try:
        status = add_ciphertext(
            cfg,
            payload,
            ciphertext_path,
            expected_sha256,
            kind=kind,
            dry_run=dry_run,
        )
    except _common.Abort as exc:
        click.echo(f"ABORT: {exc}", err=True)
        raise SystemExit(2) from None
    raise SystemExit(status)


@click.command("install-bundle")
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--dry-run", is_flag=True, help="Show which host misses it; install nothing."
)
@click.option(
    "--yes",
    is_flag=True,
    help="Skip the typed 'install' (logged); refused for a new entry.",
)
@_CONFIG
def install_bundle_cmd(directory, dry_run, yes, config_path) -> None:
    """Send the kept signed bundle in DIRECTORY to the hosts that miss it.

    For after add, approve, put, remove or rotate reported a failed host:
    the same manifest and the same signature, nothing is signed again. A
    host that has it already is only verified again, so this can be
    repeated. A host with a later manifest keeps it. DIRECTORY must be
    yours and not writable by others; it is only read. Exits 1 while a
    host still misses the change or does not verify.

    \b
    Example:
      $ scitex-security credentials install-bundle \\
          ~/.scitex/security/runtime/add-backup-repo.gpg-20261225T090000Z --dry-run
    """
    from ._release import install_bundle

    cfg = _settings(config_path)
    _common.CHANNEL = _PlainChannel()
    try:
        status = install_bundle(cfg, directory, dry_run=dry_run, yes=yes)
    except _common.Abort as exc:
        click.echo(f"ABORT: {exc}", err=True)
        raise SystemExit(2) from None
    raise SystemExit(status)


# EOF
