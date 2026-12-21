#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_reexec.py

"""Run the same ``scitex-security keeper ...`` command as the keeper account.

The keeper's files belong to its own account (state, store, GnuPG home), so
a command run by root or by an administrator is re-executed as that account
with ``sudo -u <user> -H <venv>/bin/scitex-security keeper ARGS``: an argv
list, never a shell string.
"""

from __future__ import annotations

import os
import pwd
import sys
from typing import Callable, List, Optional, Sequence

from ..secret._common import SecretError, say
from ._discover import Deployment

GROUP = "keeper"


def keeper_args(argv: Sequence[str]) -> List[str]:
    """The words after ``keeper`` in a command line (``sys.argv``)."""
    words = list(argv[1:])
    if GROUP not in words:
        raise SecretError("cannot find the 'keeper' word on the command line")
    return words[words.index(GROUP) + 1 :]


def sudo_argv(dep: Deployment, args: Sequence[str]) -> List[str]:
    return ["sudo", "-u", dep.user, "-H", str(dep.exe), GROUP, *args]


def current_user() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def as_keeper(
    dep: Deployment,
    *,
    allow_root: bool = False,
    user: Optional[str] = None,
    argv: Optional[Sequence[str]] = None,
    execvp: Callable[[str, List[str]], None] = os.execvp,
) -> bool:
    """Return True when this process may act itself; otherwise replace it
    with the same command run as the keeper account (does not return)."""
    me = current_user() if user is None else user
    if me == dep.user or (allow_root and me == "root"):
        return True
    command = sudo_argv(dep, keeper_args(sys.argv if argv is None else argv))
    say(f"(as the keeper account {dep.user}: {' '.join(command)})")
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        execvp(command[0], command)
    except OSError as exc:
        raise SecretError(f"cannot run sudo: {exc}") from None
    return False


__all__ = ["as_keeper", "current_user", "keeper_args", "sudo_argv"]

# EOF
