"""``scitex-security password {make,show-rules}``.

stdout is the payload only (one password per line, or JSON); diagnostics go
to stderr; a request outside the rules exits 2.
"""

from __future__ import annotations

import json
import sys

import click

from ._password_api import PasswordRuleError, generate, rules


@click.group("password")
def password_group() -> None:
    """Generate random passwords (Python ``secrets``); nothing is stored."""


@password_group.command("make")
@click.option("--length", type=int, default=None, help="Characters, 8 to 128 (32).")
@click.option("--count", type=int, default=None, help="How many, 1 to 10 (1).")
@click.option(
    "--classes",
    default=None,
    help="Comma list of lower,upper,digits,symbols (default: all four).",
)
@click.option(
    "--symbols", "allowed_symbols", default=None, help="Symbols to draw from."
)
@click.option(
    "--avoid-look-alike",
    "avoid_lookalikes",
    is_flag=True,
    help="Leave out 0 O o 1 l I |.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit the full result as JSON.")
def make_cmd(length, count, classes, allowed_symbols, avoid_lookalikes, as_json):
    """Print COUNT random passwords, one per line.

    \b
    Example:
      $ scitex-security password make --length 40 --count 3
      $ scitex-security password make --classes lower,digits --json
    """
    try:
        result = generate(
            length=length,
            count=count,
            classes=classes.split(",") if classes else None,
            allowed_symbols=allowed_symbols,
            avoid_lookalikes=True if avoid_lookalikes else None,
        )
    except PasswordRuleError as exc:
        click.echo(f"scitex-security password: ERROR: {exc}", err=True)
        sys.exit(2)
    if as_json:
        click.echo(json.dumps(result, indent=2))
        return
    click.echo("\n".join(result["passwords"]))
    click.echo(f"entropy: {result['entropy_bits']} bits", err=True)


@password_group.command("show-rules")
@click.option("--json", "as_json", is_flag=True, help="Emit the rule set as JSON.")
def show_rules_cmd(as_json):
    """Show the generation rules: classes, defaults and limits.

    \b
    Example:
      $ scitex-security password show-rules
      $ scitex-security password show-rules --json
    """
    rule_set = rules()
    if as_json:
        click.echo(json.dumps(rule_set, indent=2))
        return
    length, count = rule_set["length"], rule_set["count"]
    click.echo(
        f"length: {length['min']} to {length['max']} (default {length['default']})"
    )
    click.echo(f"count: {count['min']} to {count['max']} (default {count['default']})")
    for c in rule_set["classes"]:
        click.echo(f"class {c['name']}: {c['alphabet']}")
    click.echo(f"symbols allowed: {rule_set['symbols_allowed']}")
    click.echo(rule_set["guarantee"])
