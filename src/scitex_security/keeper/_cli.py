#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_cli.py

"""``scitex-security keeper {status,list,add,list-grants,allow,login-guide,migrate-names}``.

The operator's commands on the keeper host. Everything is found by itself
(:mod:`._discover`); a command that needs the keeper's files re-runs itself
as the keeper account through sudo (:mod:`._reexec`), so the operator types
the same short command as root or as himself.
"""

from __future__ import annotations

import json
import os
import sys

import click
import scitex_logging as _slogging

from .._config import ConfigError
from ..secret._common import SecretError, err, report, say, warn

_STDOUT = _slogging.getPlainConsole(__name__)


def _fail(exc: Exception) -> None:
    if isinstance(exc, SecretError):
        report(exc)
        sys.exit(exc.code)
    err(f"scitex-security keeper: ERROR: {exc}")
    sys.exit(1)


def _deployment():
    from ._discover import discover

    return discover()


def _keeper_here(*, allow_root: bool = False):
    """The deployment, once this process is (or became) the keeper account.
    The keeper's own unit settings and config are put in the environment,
    so the ``secret`` code paths reused here see the keeper's settings."""
    from ._discover import env_for
    from ._reexec import as_keeper

    dep = _deployment()
    as_keeper(dep, allow_root=allow_root)
    os.environ.update(env_for(dep, os.environ))
    return dep


def _grants() -> list:
    from ..secret._grant_cli import keeper

    return keeper()("status", all=True, everyone=True)["grants"]


@click.group("keeper")
def keeper_group() -> None:
    """The secret keeper on this host: run these on the keeper (root is fine).

    \b
      scitex-security keeper status          # 状態を見る / keeper status
      scitex-security keeper list            # 保管中の秘密 / stored secrets
      scitex-security keeper add NAME        # 秘密を保管 / store a secret
      scitex-security keeper list-grants     # 貸出の状況 / current grants
      scitex-security keeper allow PATTERN   # 貸出可にする / make lendable
    The unit, account, venv and paths are found automatically.
    """


# -------------------------------------------------------------------- status
@keeper_group.command("status")
@click.option("--json", "as_json", is_flag=True, help="Emit the status as JSON.")
def status_cmd(as_json: bool) -> None:
    """One screen: service, account, paths, secrets, allow patterns, grants.

    \b
    Example:
      $ scitex-security keeper status
    """
    from ._discover import run
    from ._listing import stored_secrets

    try:
        dep = _keeper_here()
        settings = dep.settings()
        _, active = run(["systemctl", "is-active", dep.unit])
        entries = stored_secrets(settings.store, settings.requestable)
        try:
            live = [g for g in _grants() if g["state"] in ("pending", "approved")]
            grants = str(len(live))
        except (SecretError, ConfigError, OSError) as exc:
            grants = f"? ({exc})"
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    info = {
        **dep.as_dict(),
        "active": active.strip() or "unknown",
        "store": str(settings.store),
        "secrets": len(entries),
        "allow": list(settings.allow),
        "deny": list(settings.deny),
        "live_grants": grants,
    }
    if as_json:
        _STDOUT.emit(json.dumps(info, indent=2, ensure_ascii=False))
        return
    rows = [
        ("service / サービス", f"{dep.unit}: {info['active']}"),
        ("account / アカウント", dep.user),
        ("venv", str(dep.venv)),
        ("config / 設定", str(dep.config)),
        ("store / 保管場所", str(settings.store)),
        ("secrets / 秘密の数", str(len(entries))),
        ("allow / 貸出可", ", ".join(settings.allow) or "(none: nothing is lendable)"),
        ("deny / 貸出不可", ", ".join(settings.deny) or "-"),
        ("live grants / 貸出中", grants),
    ]
    for label, value in rows:
        _STDOUT.emit(f"{label:<22} {value}")


# ---------------------------------------------------------------------- list
@keeper_group.command("list")
@click.option("--json", "as_json", is_flag=True, help="Emit the list as JSON.")
def list_cmd(as_json: bool) -> None:
    """Stored restricted secrets: name, date, size, lendable (never contents).

    \b
    Example:
      $ scitex-security keeper list
    """
    from ._listing import format_table, stored_secrets

    try:
        dep = _keeper_here()
        settings = dep.settings()
        entries = stored_secrets(settings.store, settings.requestable)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if as_json:
        _STDOUT.emit(json.dumps([e.as_dict() for e in entries], indent=2))
        return
    for line in format_table(entries):
        _STDOUT.emit(line)


# ----------------------------------------------------------------------- add
def _confirm_on_tty(question: str) -> bool:
    """Ask on the terminal, never on stdin: stdin may carry the secret."""
    try:
        with open("/dev/tty", "r+", encoding="utf-8") as tty:
            tty.write(f"{question} [y/N] ")
            tty.flush()
            return tty.readline().strip().lower() in ("y", "yes")
    except OSError:
        raise SecretError("no terminal to confirm the replacement on: add --yes")


@keeper_group.command("add")
@click.argument("name")
@click.option("--replace", is_flag=True, help="Replace a secret already stored.")
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    help="Check NAME; show target and lendability; read and write nothing.",
)
@click.option(
    "--yes", "-y", "yes", is_flag=True, help="Replace without asking (--replace)."
)
def add_cmd(name: str, replace: bool, dry_run: bool, yes: bool) -> None:
    """Store a restricted secret NAME (typed hidden, or piped on stdin).

    Same as `secret encrypt --restricted -t NAME.gpg`, run as the keeper.
    Replacing a stored secret asks on the terminal first; --yes skips it.

    \b
    Example:
      $ scitex-security keeper add cf-dns --dry-run
      $ scitex-security keeper add cf-dns
      $ printf '%s' "$TOKEN" | scitex-security keeper add cf-dns --replace --yes
    """
    from ..secret._grant_model import GrantSettings, secret_name
    from ..secret._grant_store import store_restricted
    from ._allow import check_pattern

    try:
        target = secret_name(name)
        _keeper_here()
        settings = GrantSettings.load()
        path = settings.store / target
        exists = path.exists()
        if dry_run:
            lendable = "yes (貸出可)" if settings.requestable(target) else "no (不可)"
            if exists and not replace:
                action = "refuse: already stored (add --replace)"
            else:
                action = "replace" if exists else "store new"
            _STDOUT.emit(f"name / 名前          {target[:-4]}")
            _STDOUT.emit(f"target / 保管先      {path}")
            _STDOUT.emit(f"action / 動作        {action}")
            _STDOUT.emit(f"lendable / 貸出      {lendable}")
            say("dry run: no value was read and nothing was written")
            return
        if replace and exists and not yes:
            if not _confirm_on_tty(f"replace the stored secret {target[:-4]}?"):
                say("not replaced (nothing changed)")
                return
        say(store_restricted(target, None, replace=replace))
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if not settings.requestable(target):
        stem = check_pattern(target)
        warn(
            f"{stem} is stored but NOT lendable (貸出不可): no allow pattern matches it."
        )
        warn(f"  make it lendable:  scitex-security keeper allow {stem}")


# --------------------------------------------------------------- list-grants
@keeper_group.command("list-grants")
@click.option("--json", "as_json", is_flag=True, help="Emit the grants as JSON.")
def list_grants_cmd(as_json: bool) -> None:
    """Every grant of every caller, open and closed, as a table.

    \b
    Example:
      $ scitex-security keeper list-grants
    """
    try:
        _keeper_here()
        grants = _grants()
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if as_json:
        _STDOUT.emit(json.dumps(grants, indent=2, ensure_ascii=False))
        return
    if not grants:
        say("no grants yet (貸出なし)")
        return
    header = ("REQUESTED", "STATE", "NAME", "CLIENT/AGENT", "LEFT", "REASON")
    rows = [
        (
            g.get("requested_at") or "-",
            g["state"],
            g["name"],
            "/".join(x for x in (g.get("client"), g.get("agent")) if x),
            "-" if g.get("seconds_left") is None else f"{g['seconds_left']}s",
            g.get("reason", "")
            + (f" ({g['close_reason']})" if g.get("close_reason") else ""),
        )
        for g in grants
    ]
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(5)]
    for r in [header, *rows]:
        cells = [r[i].ljust(widths[i]) for i in range(5)]
        _STDOUT.emit("  ".join(cells) + "  " + r[5])


# --------------------------------------------------------------------- allow
@keeper_group.command("allow")
@click.argument("pattern", required=False)
@click.option(
    "--remove",
    "remove",
    metavar="PATTERN",
    default=None,
    help="Remove PATTERN from allow.",
)
def allow_cmd(pattern, remove) -> None:
    """Show the allow/deny lists, or make PATTERN lendable (then restart).

    PATTERN is a name or a glob (cf-*). As root the keeper is restarted so
    the change applies; otherwise the one restart command is printed.

    \b
    Example:
      $ scitex-security keeper allow
      $ scitex-security keeper allow cf-dns
      $ scitex-security keeper allow --remove cf-dns
    """
    from ._allow import patterns, update_config

    if pattern and remove:
        err("give either PATTERN or --remove PATTERN, not both")
        sys.exit(2)
    try:
        dep = _keeper_here(allow_root=True)
        if not (pattern or remove):
            text = (
                dep.config.read_text(encoding="utf-8") if dep.config.is_file() else ""
            )
            allow, deny = patterns(text)
            _STDOUT.emit("allow / 貸出可:   " + (", ".join(allow) or "(none)"))
            _STDOUT.emit("deny  / 貸出不可: " + (", ".join(deny) or "-"))
            return
        changed = update_config(dep.config, remove or pattern, remove=bool(remove))
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    word = remove or pattern
    if not changed:
        say(f"no change: {word} is {'not' if remove else 'already'} in allow")
        return
    say(
        f"{'removed' if remove else 'added'} {word} {'from' if remove else 'to'} allow in {dep.config}"
    )
    apply_change(dep)


def apply_change(dep) -> None:
    """Restart the keeper so a config change applies (as root), or print
    the one command that does; a unit that does not come back is an error."""
    from ._discover import run
    from ._reexec import current_user

    restart = ["systemctl", "restart", dep.unit]
    if current_user() != "root":
        say(f"apply it (needs root):  sudo {' '.join(restart)}")
        return
    code, _ = run(restart)
    _, active = run(["systemctl", "is-active", dep.unit])
    if code != 0 or active.strip() != "active":
        _fail(
            SecretError(
                f"restarted {dep.unit} but it is {active.strip() or 'not active'}: journalctl -u {dep.unit}"
            )
        )
    say(f"restarted {dep.unit}: active")


# --------------------------------------------------------------- login-guide
@keeper_group.command("login-guide")
@click.option(
    "--install",
    "do_install",
    is_flag=True,
    help="Write /etc/profile.d/scitex-security-keeper.sh (root).",
)
@click.option(
    "--print", "do_print", is_flag=True, help="Show the guide without writing."
)
def login_guide_cmd(do_install: bool, do_print: bool) -> None:
    """Show the five keeper commands at every login on this host.

    \b
    Example:
      $ sudo scitex-security keeper login-guide --install
      $ scitex-security keeper login-guide --print
    """
    from ._guide import guide_text, install

    if not do_install:
        _STDOUT.emit(guide_text().rstrip("\n"))
        return
    try:
        path = install()
    except (SecretError, OSError) as exc:
        _fail(exc)
    say(f"installed {path}: shown at every interactive login")


# ------------------------------------------------------------- migrate-names
@keeper_group.command("migrate-names")
@click.option(
    "--dry-run",
    "mode",
    flag_value="dry-run",
    default=True,
    help="Print every step (default).",
)
@click.option(
    "--apply", "mode", flag_value="apply", help="Do it (root, old unit present)."
)
def migrate_names_cmd(mode: str) -> None:
    """Rename the keeper account to scitex-security (unit scitex-security-keeper).

    Default: print the plan only. --apply runs it, verifies the new service
    is active, and leaves removing the old account as a printed manual step.

    \b
    Example:
      $ sudo scitex-security keeper migrate-names
      $ sudo scitex-security keeper migrate-names --apply
    """
    from ._discover import run
    from ._migrate import apply_plan, build_plan, gather

    try:
        plan = build_plan(gather(_deployment(), run))
        if mode != "apply":
            for line in plan.lines():
                _STDOUT.emit(line)
            say("dry run: nothing was changed (--apply does it)")
            return
        apply_plan(plan, run)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    say("migrated: the keeper now runs as scitex-security. Remaining, by hand:")
    for line in plan.manual:
        _STDOUT.emit(f"  $ {line}")


from ._configure import configure_cmd  # noqa: E402  (needs keeper_group's helpers)

keeper_group.add_command(configure_cmd)

__all__ = ["apply_change", "keeper_group"]

# EOF
