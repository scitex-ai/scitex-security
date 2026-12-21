#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_allow.py

"""Edit ``secret_grants.allow`` in the keeper's config.yaml.

Every other key is kept (order too); the file is replaced atomically with
its previous mode and owner, and the previous text is kept beside it as
``config.yaml.prev`` (YAML comments do not survive a round trip there).
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import List, Tuple

import yaml

from ..secret._common import SecretError
from ..secret._grant_model import CONFIG_SECTION

_PATTERN_RE = re.compile(r"[A-Za-z0-9._@+*?\[\]!-]{1,64}")


def check_pattern(pattern: str) -> str:
    stem = pattern[:-4] if pattern.endswith(".gpg") else pattern
    if not _PATTERN_RE.fullmatch(stem):
        raise SecretError(
            f"bad pattern {pattern!r}: a name or a glob such as 'cf-*' "
            "(letters, digits, . _ @ + - and * ? [ ])",
            code=2,
        )
    return stem


def _as_list(value) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def patterns(text: str) -> Tuple[List[str], List[str]]:
    """(allow, deny) of a config text."""
    data = yaml.safe_load(text) or {}
    sec = data.get(CONFIG_SECTION) if isinstance(data, dict) else None
    sec = sec if isinstance(sec, dict) else {}
    return _as_list(sec.get("allow")), _as_list(sec.get("deny"))


def edit_allow(text: str, pattern: str, *, remove: bool = False) -> Tuple[str, bool]:
    """(new text, changed): ``pattern`` added to (or removed from) allow."""
    pattern = check_pattern(pattern)
    data = yaml.safe_load(text) if text.strip() else {}
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise SecretError("the keeper config is not a YAML mapping")
    sec = data.get(CONFIG_SECTION)
    if sec is None:
        sec = data[CONFIG_SECTION] = {}
    if not isinstance(sec, dict):
        raise SecretError(f"{CONFIG_SECTION} in the keeper config is not a mapping")
    allow = _as_list(sec.get("allow"))
    if remove:
        if pattern not in allow:
            return text, False
        allow.remove(pattern)
    else:
        if pattern in allow:
            return text, False
        allow.append(pattern)
    sec["allow"] = allow
    out = yaml.safe_dump(
        data, sort_keys=False, allow_unicode=True, default_flow_style=False
    )
    return out, True


def write_atomic(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` keeping its mode and owner."""
    st = path.stat()
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        os.fchmod(fd, stat.S_IMODE(st.st_mode))
        if (os.fstat(fd).st_uid, os.fstat(fd).st_gid) != (st.st_uid, st.st_gid):
            os.fchown(fd, st.st_uid, st.st_gid)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def update_config(path: Path, pattern: str, *, remove: bool = False) -> bool:
    """Edit the file at ``path``; True when it changed."""
    if not path.is_file():
        raise SecretError(f"the keeper config does not exist: {path}")
    old = path.read_text(encoding="utf-8")
    new, changed = edit_allow(old, pattern, remove=remove)
    if changed:
        backup = path.with_name(path.name + ".prev")
        if not backup.exists():
            backup.write_text("", encoding="utf-8")
            st = path.stat()
            os.chmod(backup, stat.S_IMODE(st.st_mode))
            if os.geteuid() == 0:
                os.chown(backup, st.st_uid, st.st_gid)
        write_atomic(backup, old)
        write_atomic(path, new)
    return changed


__all__ = ["check_pattern", "edit_allow", "patterns", "update_config", "write_atomic"]

# EOF
