#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_store.py

"""Where the store is, what it holds, and which name a query means.

Store resolution (decrypt / list)
    1. ``$PW_DIR`` -- explicit and EXCLUSIVE: never second-guessed, never
       fallen back from. (A fallback that "repairs" an explicit argument once
       aimed a test run at the operator's live store.)
    2. ``~/.pw``
    3. each fallback store, in order: ``$SCITEX_SECURITY_SECRET_FALLBACK_STORES``
       (``os.pathsep``-separated) or ``secret.fallback_stores`` in the
       scitex-security config. Useful where ``$HOME`` differs from the store
       owner's home (an agent container). Nothing fleet-specific is built in.

    A target is looked up in the first store that ACTUALLY CONTAINS it, not
    the first directory that exists: an empty ``~/.pw`` must not shadow a
    populated fallback store.

Recipient repo (encrypt / recipients)
    ``$PW_REPO`` (exclusive; must exist), else ``~/.dotfiles``, else the
    first existing fallback repo (``$SCITEX_SECURITY_SECRET_FALLBACK_REPOS`` /
    ``secret.fallback_repos``). Recipients live in ``<repo>/src/.gnupg.d/``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Mapping, Optional, Sequence, Tuple

from ._common import SecretError, is_noise, say

ENV_STORE = "PW_DIR"
ENV_REPO = "PW_REPO"
ENV_FALLBACK_STORES = "SCITEX_SECURITY_SECRET_FALLBACK_STORES"
ENV_FALLBACK_REPOS = "SCITEX_SECURITY_SECRET_FALLBACK_REPOS"
RECIPIENTS_SUBDIR = Path("src") / ".gnupg.d"
N_SUGGEST = 5
EXTENSIONS = (".gpg", ".ssl")


def _env(environ: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    return os.environ if environ is None else environ


def _fallbacks(
    env_name: str, config_key: str, environ: Mapping[str, str]
) -> List[Path]:
    raw = environ.get(env_name)
    if raw is not None:
        items = [p for p in raw.split(os.pathsep) if p]
    else:
        from .._config import config_section, load_config

        section = config_section(load_config(), "secret")
        value = section.get(config_key) or []
        if isinstance(value, str):
            value = [value]
        items = [str(v) for v in value]
    return [Path(os.path.expanduser(p)) for p in items]


def candidate_stores(environ: Optional[Mapping[str, str]] = None) -> List[Path]:
    """Stores to search, in precedence order (see module docstring)."""
    env = _env(environ)
    if env.get(ENV_STORE):
        return [Path(env[ENV_STORE])]
    home = Path(env.get("HOME") or Path.home())
    stores = [home / ".pw"]
    for p in _fallbacks(ENV_FALLBACK_STORES, "fallback_stores", env):
        if p not in stores:
            stores.append(p)
    return stores


def write_store(environ: Optional[Mapping[str, str]] = None) -> Path:
    """The store ``encrypt`` writes to: ``$PW_DIR``, else the first existing
    candidate, else ``~/.pw`` (created on first use -- an absent store is a
    normal first run, not a wrong answer)."""
    stores = candidate_stores(environ)
    if _env(environ).get(ENV_STORE):
        return stores[0]
    for s in stores:
        if s.is_dir():
            return s
    return stores[0]


def recipient_repo(environ: Optional[Mapping[str, str]] = None) -> Path:
    """The checkout holding ``src/.gnupg.d/<host>/{fingerprint,public.asc}``."""
    env = _env(environ)
    if env.get(ENV_REPO):
        repo = Path(env[ENV_REPO])
        if not repo.is_dir():
            raise SecretError(f"PW_REPO={env[ENV_REPO]} does not exist")
        return repo
    home = Path(env.get("HOME") or Path.home())
    candidates = [home / ".dotfiles"] + _fallbacks(
        ENV_FALLBACK_REPOS, "fallback_repos", env
    )
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


# ------------------------------------------------------------------ contents
def _names_in(store: Path) -> List[str]:
    if not store.is_dir():
        return []
    out = set()
    for p in store.iterdir():
        if p.suffix in EXTENSIONS and p.is_file():
            out.add(p.name)
    return sorted(out)


def all_targets(stores: Sequence[Path]) -> List[str]:
    names = set()
    for s in stores:
        names.update(_names_in(s))
    return sorted(names)


def store_for(name: str, stores: Sequence[Path]) -> Optional[Path]:
    """The first store that actually contains ``name``."""
    for s in stores:
        if (s / name).is_file():
            return s
    return None


def validate_target(target: str) -> None:
    """A target is a bare filename: no separators, no ``..``, not empty.

    Anything else lets a caller read or write outside the store
    (``../../shadow``, ``/etc/...``) or probe the filesystem.
    """
    if not target or "/" in target or ".." in target or "\0" in target:
        raise SecretError(f"bad target '{target}': use a bare filename like 'name.gpg'")


# ------------------------------------------------------------------- ranking
def _ratio(a: str, b: str) -> float:
    """1 - Levenshtein(a, b) / max(len): the ratio the shell tool used."""
    la, lb = len(a), len(b)
    if la == 0 or lb == 0:
        return 0.0
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return 1 - prev[lb] / max(la, lb)


def _stem(name: str) -> str:
    low = name.lower()
    for ext in EXTENSIONS:
        if low.endswith(ext):
            return low[: -len(ext)]
    return low


def rank_targets(query: str, names: Sequence[str], n: int) -> List[Tuple[int, str]]:
    """Rank ``names`` against ``query``; best first, at most ``n``.

    Tiers (case-insensitive): 0 same name, 1 prefix, 2 substring, 3 close
    spelling (edit-distance ratio >= 0.6 against the whole name or one of
    its ``@._-`` separated parts).
    """
    import re

    q = query.lower()
    if q.endswith(".gpg"):
        q = q[:-4]
    if q.endswith(".ssl"):
        q = q[:-4]
    rows = []
    for name in names:
        stem = _stem(name)
        if stem == q:
            tier, score = 0, 1.0
        elif stem.startswith(q):
            tier, score = 1, 1.0
        elif q in stem:
            tier, score = 2, 1.0
        else:
            score = _ratio(q, stem)
            for part in re.split(r"[@._-]", stem):
                score = max(score, _ratio(q, part))
            if score < 0.6:
                continue
            tier = 3
        rows.append((tier, -round(score, 4), len(name), name))
    rows.sort()
    return [(r[0], r[3]) for r in rows[:n]]


def suggestable_targets(
    query: str, stores: Sequence[Path], include_noise: bool
) -> List[str]:
    names = all_targets(stores)
    if include_noise or is_noise(query):
        return names
    return [n for n in names if not is_noise(n)]


def resolve_target(
    target: str,
    *,
    yes: bool = False,
    include_noise: bool = False,
    stores: Optional[Sequence[Path]] = None,
    command: str = "scitex-security secret decrypt",
) -> Tuple[Path, str]:
    """Resolve ``target`` to ``(store, name)`` of an existing entry.

    Exact name first; then ``NAME.gpg`` / ``NAME.ssl`` when exactly one
    exists; then, ONLY with ``yes``, the single candidate that contains the
    query. A fuzzy match is never used silently. Anything else raises a
    :class:`SecretError` whose notes carry the closest names.
    """
    validate_target(target)
    stores = list(stores) if stores is not None else candidate_stores()
    hit = store_for(target, stores)
    if hit is not None:
        return hit, target

    if not target.endswith(EXTENSIONS):
        g = store_for(target + ".gpg", stores)
        s = store_for(target + ".ssl", stores)
        if g is not None and s is None:
            say(f"using {target}.gpg")
            return g, target + ".gpg"
        if s is not None and g is None:
            say(f"using {target}.ssl")
            return s, target + ".ssl"
        if g is not None and s is not None:
            raise SecretError(
                f"'{target}' is ambiguous: both {target}.gpg and {target}.ssl exist; name one."
            )

    ranked = rank_targets(
        target, suggestable_targets(target, stores, include_noise), 50
    )
    close = [name for tier, name in ranked if tier <= 2]
    if yes and len(close) == 1:
        say(f"using {close[0]} (unique match for '{target}', accepted by -y)")
        return store_for(close[0], stores), close[0]

    notes: list = []
    if ranked:
        notes += [f"  did you mean: {name}" for _, name in ranked[:N_SUGGEST]]
        if len(close) == 1:
            notes.append(
                f"  re-run with:  {command} -t {close[0]}   (or add -y to accept it)"
            )
        elif len(close) > 1:
            notes.append(
                f"  {len(close)} targets contain '{target}'; name the one you mean (-y needs a unique match)."
            )
    else:
        notes.append("  no similar targets.")
    notes.append(f"  searched: {' '.join(str(s) for s in stores)}")
    notes.append(
        "  list:     scitex-security secret list [PATTERN]   (-a includes bash-config-*/bash-archive-*)"
    )
    raise SecretError(f"Target '{target}' not found.", notes)


# ------------------------------------------------------------------- listing
@dataclass
class StoreListing:
    """One store's entry in :func:`list_targets`."""

    store: Path
    shown: List[str]
    total: int
    hidden_noise: int
    pattern: str = ""
    suggestions: List[str] = field(default_factory=list)

    def summary(self, include_noise: bool) -> str:
        note = f"{len(self.shown)} of {self.total} targets"
        if self.pattern:
            note += f" matching '{self.pattern}'"
        if not include_noise and self.hidden_noise:
            note += (
                f"; {self.hidden_noise} bash-config/bash-archive hidden, -a shows them"
            )
        return f"store: {self.store}  ({note})"


def list_targets(
    pattern: Optional[str] = None,
    include_noise: bool = False,
    stores: Optional[Sequence[Path]] = None,
) -> List[StoreListing]:
    """List every non-empty store's targets, optionally filtered.

    Parameters
    ----------
    pattern : str, optional
        Case-insensitive substring filter.
    include_noise : bool
        Include ``bash-config-*`` / ``bash-archive-*`` entries.

    Raises
    ------
    SecretError
        When no candidate store holds any target.
    """
    pattern = pattern or ""
    stores = list(stores) if stores is not None else candidate_stores()
    out: List[StoreListing] = []
    for s in stores:
        names = _names_in(s)
        if not names:
            continue
        n_noise = sum(1 for n in names if is_noise(n))
        shown = names if include_noise else [n for n in names if not is_noise(n)]
        if pattern:
            shown = [n for n in shown if pattern.lower() in n.lower()]
        listing = StoreListing(s, shown, len(names), n_noise, pattern)
        if not shown and pattern:
            listing.suggestions = [
                name
                for _, name in rank_targets(
                    pattern,
                    suggestable_targets(pattern, stores, include_noise),
                    N_SUGGEST,
                )
            ]
        out.append(listing)
    if not out:
        raise SecretError("No password store with targets found.")
    return out


# EOF
