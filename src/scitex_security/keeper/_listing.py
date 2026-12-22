#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_listing.py

"""The keeper's restricted secrets as a table: name, date, size, lendable.

Only file names and metadata are read; never a ciphertext's contents.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, List, Sequence

LENDABLE = "貸出可 (lendable)"
NOT_LENDABLE = "不可 (not lendable)"


@dataclass(frozen=True)
class Entry:
    name: str
    date: str
    size: int
    lendable: bool

    def as_dict(self) -> dict:
        return asdict(self)


def stored_secrets(store: Path, requestable: Callable[[str], bool]) -> List[Entry]:
    """``*.gpg`` files directly in ``store`` (not ``.retired/``), sorted."""
    if not store.is_dir():
        return []
    entries = []
    for path in sorted(store.glob("*.gpg")):
        if not path.is_file():
            continue
        st = path.stat()
        date = dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
        stem = path.name[:-4]
        entries.append(Entry(stem, date, st.st_size, bool(requestable(path.name))))
    return entries


def format_table(entries: Sequence[Entry]) -> List[str]:
    if not entries:
        return [
            "(no restricted secrets stored: add one with scitex-security keeper add NAME)"
        ]
    width = max(len("NAME"), *(len(e.name) for e in entries))
    lines = [f"{'NAME':<{width}}  {'DATE':<16}  {'SIZE':>6}  LEND"]
    for e in entries:
        mark = LENDABLE if e.lendable else NOT_LENDABLE
        lines.append(f"{e.name:<{width}}  {e.date:<16}  {e.size:>6}  {mark}")
    return lines


__all__ = ["Entry", "LENDABLE", "NOT_LENDABLE", "format_table", "stored_secrets"]

# EOF
