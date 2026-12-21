#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_guide.py

"""The five keeper commands, shown at every interactive login on the keeper.

Installed as ``/etc/profile.d/scitex-security-keeper.sh``: POSIX sh, sourced
by every login shell (root's included, ``su -`` and ``sudo -i`` too), and
silent for non-interactive shells so scp/rsync are not disturbed.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from ..secret._common import SecretError

PROFILE_PATH = Path("/etc/profile.d/scitex-security-keeper.sh")

GUIDE_LINES = (
    "scitex-security keeper status          # 状態を見る / keeper status",
    "scitex-security keeper list            # 保管中の秘密 / stored secrets",
    "scitex-security keeper add NAME        # 秘密を保管 / store a secret",
    "scitex-security keeper list-grants     # 貸出の状況 / current grants",
    "scitex-security keeper allow PATTERN   # 貸出可にする / make lendable",
)


def guide_text() -> str:
    return "\n".join(GUIDE_LINES) + "\n"


def profile_script() -> str:
    body = guide_text()
    return (
        "# Installed by: scitex-security keeper login-guide --install\n"
        "# The secret keeper's commands, shown at interactive logins only.\n"
        'case "$-" in\n'
        "  *i*)\n"
        "    cat <<'SCITEX_KEEPER_GUIDE'\n"
        f"{body}"
        "SCITEX_KEEPER_GUIDE\n"
        "    ;;\n"
        "esac\n"
    )


def install(path: Path = PROFILE_PATH) -> Path:
    """Write the login script (mode 0644) atomically."""
    if path == PROFILE_PATH and os.geteuid() != 0:
        raise SecretError(
            f"writing {path} needs root: sudo scitex-security keeper login-guide --install"
        )
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(profile_script(), encoding="utf-8")
    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    os.replace(tmp, path)
    return path


__all__ = ["GUIDE_LINES", "PROFILE_PATH", "guide_text", "install", "profile_script"]

# EOF
