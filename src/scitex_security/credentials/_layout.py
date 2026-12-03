#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_layout.py

"""User-side layout of the credential store: one root, three parts.

The root is ONE value so the directory name can change in one place:

1. ``$SCITEX_SECURITY_HOME``
2. ``$SCITEX_DIR/security``
3. ``~/.scitex/security``

Under it::

    config.yaml   fleet facts (hosts, issuer fingerprint, paths); no secrets
    store/        *.gpg ciphertext, per machine, never committed
    runtime/      logs, receipts, decision logs
    trust ->      symlink to the root-owned trust dir (``/etc/scitex-secrets``),
                  for searchability only; read-only for users

The root trust anchor (manifest, signature, issuer key, verifier) stays
root-owned under ``/etc`` and ``/opt``: a user-writable manifest would
defeat the verifier. :func:`migration_plan` maps today's scattered
locations onto this layout; it only plans, it never moves anything.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Mapping, Optional

ENV_HOME = "SCITEX_SECURITY_HOME"


def security_home(environ: Optional[Mapping[str, str]] = None) -> Path:
    """The user-side root (see module docstring for the precedence)."""
    env = os.environ if environ is None else environ
    if env.get(ENV_HOME):
        return Path(env[ENV_HOME]).expanduser()
    if env.get("SCITEX_DIR"):
        return Path(env["SCITEX_DIR"]).expanduser() / "security"
    return Path.home() / ".scitex" / "security"


def store_dir(environ: Optional[Mapping[str, str]] = None) -> Path:
    return security_home(environ) / "store"


def runtime_dir(environ: Optional[Mapping[str, str]] = None) -> Path:
    return security_home(environ) / "runtime"


def trust_link(environ: Optional[Mapping[str, str]] = None) -> Path:
    """``<root>/trust``: a symlink to the root-owned trust dir (created by the installer)."""
    return security_home(environ) / "trust"


def trust_link_state(trust_dir: str, environ: Optional[Mapping[str, str]] = None) -> str:
    """``ok`` | ``missing`` | ``WRONG-TARGET`` | ``NOT-A-LINK`` for :func:`trust_link`."""
    link = trust_link(environ)
    if not link.is_symlink():
        return "NOT-A-LINK" if link.exists() else "missing"
    return "ok" if Path(os.readlink(link)) == Path(trust_dir) else "WRONG-TARGET"


@dataclass(frozen=True)
class MigrationStep:
    """One planned move: what is there now, where it goes, and how many files."""

    source: str
    target: str
    files: int
    action: str  # "move" | "keep" | "absent" | "review"
    note: str = ""


def _count(path: Path, pattern: str = "*") -> int:
    try:
        return sum(1 for p in path.glob(pattern) if p.is_file())
    except OSError:
        return 0


def migration_plan(
    home: Optional[Path] = None,
    environ: Optional[Mapping[str, str]] = None,
    trust_dir: str = "/etc/scitex-secrets",
) -> List[MigrationStep]:
    """Map the current locations onto the layout. Names and counts only; no content read."""
    home = home or Path.home()
    root = security_home(environ)
    steps: List[MigrationStep] = []

    def add(source: Path, target: Path, pattern: str, action: str, note: str = ""):
        exists = source.exists() or source.is_symlink()
        steps.append(
            MigrationStep(
                source=str(source),
                target=str(target),
                files=_count(source, pattern) if exists else 0,
                action=action if exists else "absent",
                note=note,
            )
        )

    pw = home / ".pw"
    note = ""
    if pw.is_symlink():
        note = f"symlink to {os.readlink(pw)}; repoint after the move"
    add(pw, root / "store", "*.gpg", "move", note)
    add(
        home / ".dotfiles" / "src" / ".pw",
        root / "store",
        "*.gpg",
        "review",
        "tracked ciphertext in dotfiles; the store becomes per machine (gitignored)",
    )
    add(
        home / ".bash.d" / "secrets",
        root / "store",
        "*.src",
        "review",
        "shell loaders: keep the loaders, point them at the store",
    )
    legacy_runtime = home / ".scitex" / "security" / "runtime"
    if legacy_runtime.resolve() != (root / "runtime").resolve():
        add(legacy_runtime, root / "runtime", "*", "move")
    else:
        steps.append(
            MigrationStep(
                str(legacy_runtime),
                str(root / "runtime"),
                _count(legacy_runtime),
                "keep",
                "already in place",
            )
        )
    state = trust_link_state(trust_dir, environ)
    steps.append(
        MigrationStep(
            trust_dir, str(root / "trust"), 0,
            "keep" if state == "ok" else "link",
            "symlink for searchability; the trust dir stays root-owned"
            + ("" if state in ("ok", "missing") else f" (current: {state})"),
        )
    )
    return steps


# EOF
