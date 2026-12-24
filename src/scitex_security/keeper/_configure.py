#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_configure.py

"""``scitex-security keeper configure``: show or tune the lending limits.

For a deployment whose config pins older, stricter values (``max_reads:
1``, ``max_ttl: 1h``, five requests an hour): one command sets the keys
the operator may tune, keeps every other key, replaces the file
atomically with its mode and owner (``_allow.write_atomic``, the previous
text kept as ``config.yaml.prev``) and, as root, restarts the keeper.

Only time and count limits are tunable here. The safety rules -- approval,
the authenticator, allow/deny, one live grant per caller and secret, one
open question at a time -- are not.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import click
import scitex_logging as _slogging
import yaml

from .._config import ConfigError
from ..secret._common import SecretError, say
from ..secret._grant_model import (
    CONFIG_SECTION,
    DEFAULT_MAX_TTL_S,
    DEFAULT_REQUESTS_PER_HOUR,
    DEFAULT_TTL_S,
    HARD_MAX_APPROVAL_WINDOW_S,
    HARD_MAX_TTL_S,
    format_ttl,
    parse_ttl,
)

_STDOUT = _slogging.getPlainConsole(__name__)

#: key -> (kind, default shown when the config does not set it)
TUNABLE: Dict[str, Tuple[str, str]] = {
    "max_reads": ("count", "0"),
    "default_ttl": ("duration", format_ttl(DEFAULT_TTL_S)),
    "max_ttl": ("duration", format_ttl(DEFAULT_MAX_TTL_S)),
    "max_requests_per_hour": ("count", str(DEFAULT_REQUESTS_PER_HOUR)),
    "approval_window": ("duration", "60m"),
    "totp_max_age": ("duration", "5m"),
}


def parse_assignment(text: str) -> Tuple[str, object]:
    """``KEY=VALUE`` as (key, value to store), checked."""
    key, sep, value = text.partition("=")
    key, value = key.strip(), value.strip()
    if not sep or key not in TUNABLE:
        raise SecretError(
            f"bad setting {text!r}: use KEY=VALUE with KEY one of "
            + ", ".join(TUNABLE),
            code=2,
        )
    kind = TUNABLE[key][0]
    if kind == "count":
        if not value.isdigit():
            raise SecretError(f"{key} must be a whole number (got {value!r})", code=2)
        return key, int(value)
    seconds = parse_ttl(value)
    ceiling = HARD_MAX_APPROVAL_WINDOW_S if key == "approval_window" else HARD_MAX_TTL_S
    if seconds > ceiling:
        raise SecretError(
            f"{key}={value} is above the hard ceiling {format_ttl(ceiling)}", code=2
        )
    return key, format_ttl(seconds)


def _section(text: str) -> "tuple[dict, dict]":
    data = yaml.safe_load(text) if text.strip() else {}
    data = {} if data is None else data
    if not isinstance(data, dict):
        raise SecretError("the keeper config is not a YAML mapping")
    sec = data.setdefault(CONFIG_SECTION, {})
    if not isinstance(sec, dict):
        raise SecretError(f"{CONFIG_SECTION} in the keeper config is not a mapping")
    return data, sec


def current(text: str) -> List[Tuple[str, str, bool]]:
    """(key, value, set in the config?) for every tunable key."""
    _data, sec = _section(text)
    return [
        (k, str(sec[k]) if k in sec else default, k in sec)
        for k, (_kind, default) in TUNABLE.items()
    ]


def edit_settings(text: str, assignments: Sequence[str]) -> Tuple[str, List[str]]:
    """(new text, ``key: old -> new`` lines); text unchanged when nothing is."""
    data, sec = _section(text)
    changes = []
    for item in assignments:
        key, value = parse_assignment(item)
        old = sec.get(key, TUNABLE[key][1] + " (default)")
        if key in sec and str(sec[key]) == str(value):
            continue
        sec[key] = value
        changes.append(f"{key}: {old} -> {value}")
    if not changes:
        return text, []
    out = yaml.safe_dump(
        data, sort_keys=False, allow_unicode=True, default_flow_style=False
    )
    return out, changes


def update_settings(path: Path, assignments: Sequence[str]) -> List[str]:
    """Edit the file at ``path`` (backup + atomic replace); the changes."""
    from ._allow import write_atomic

    if not path.is_file():
        raise SecretError(f"the keeper config does not exist: {path}")
    old = path.read_text(encoding="utf-8")
    new, changes = edit_settings(old, assignments)
    if changes:
        backup = path.with_name(path.name + ".prev")
        if not backup.exists():
            backup.write_text("", encoding="utf-8")
            st = path.stat()
            os.chmod(backup, stat.S_IMODE(st.st_mode))
            if os.geteuid() == 0:
                os.chown(backup, st.st_uid, st.st_gid)
        write_atomic(backup, old)
        write_atomic(path, new)
    return changes


@click.command("configure")
@click.option("--show", is_flag=True, help="Show the lending limits (default).")
@click.option(
    "--set",
    "assignments",
    multiple=True,
    metavar="KEY=VALUE",
    help="Set a limit (repeatable): " + ", ".join(TUNABLE) + ".",
)
@click.option("--dry-run", is_flag=True, help="Show the change; write nothing.")
def configure_cmd(show: bool, assignments: tuple, dry_run: bool) -> None:
    """Show or set the keeper's lending limits (reads, ttl, requests/hour).

    As root the keeper is restarted so a change applies; otherwise the one
    restart command is printed. Values not in the config show their default.

    \b
    Example:
      $ scitex-security keeper configure
      $ sudo scitex-security keeper configure --set max_reads=0 --set max_ttl=8h
      $ scitex-security keeper configure --set max_requests_per_hour=20 --dry-run
    """
    from ._cli import _fail, _keeper_here, apply_change

    try:
        dep = _keeper_here(allow_root=True)
        text = dep.config.read_text(encoding="utf-8") if dep.config.is_file() else ""
        if not assignments:
            for key, value, pinned in current(text):
                where = "config" if pinned else "default"
                _STDOUT.emit(f"{key:<22} {value:<6} ({where})")
            return
        if dry_run:
            _new, changes = edit_settings(text, assignments)
            for line in changes or ["no change"]:
                say(f"would set {line}" if changes else line)
            return
        changes = update_settings(dep.config, assignments)
    except (SecretError, ConfigError, OSError) as exc:
        _fail(exc)
    if not changes:
        say("no change: every value is already set so")
        sys.exit(0)
    for line in changes:
        say(f"set {line} in {dep.config}")
    apply_change(dep)


__all__ = [
    "TUNABLE",
    "current",
    "edit_settings",
    "parse_assignment",
    "configure_cmd",
    "update_settings",
]

# EOF
