"""``scitex-security host check``."""

from __future__ import annotations

import json

import click

from ._check import check_host


@click.group("host", invoke_without_command=True)
@click.pass_context
def host_group(ctx: click.Context) -> None:
    """Is this machine running its repaired kernel, and what waits?

    \b
    Example:
      $ scitex-security host check
      $ scitex-security host check --json
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@host_group.command("check")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON instead of text.")
@click.pass_context
def check_cmd(ctx: click.Context, as_json: bool) -> None:
    """Check kernel, restart, security updates and module blocks of this machine.

    Reads only; needs neither root nor network. For Ubuntu and Debian.
    Exit 0: good. Exit 1: something to do. Exit 2: could not be determined,
    or not supported here.

    \b
    Example:
      $ scitex-security host check
      $ scitex-security host check --json
    """
    as_json = as_json or bool((ctx.obj or {}).get("as_json"))
    report = check_host()
    click.echo(json.dumps(report.to_dict(), indent=2) if as_json else report.to_text())
    ctx.exit(report.exit_code)
