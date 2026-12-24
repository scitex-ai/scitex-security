#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/_config.py

"""SciTeX config chain for scitex-security.

Precedence (highest first; the first file that exists wins, files are
not merged):

1. an explicit path (a ``--config``-style CLI argument)
2. ``$SCITEX_SECURITY_CONFIG``
3. ``<project>/.scitex/security/config.yaml`` (nearest ``.git`` upward)
4. ``~/.scitex/security/config.yaml`` (``$SCITEX_DIR`` relocates ``~/.scitex``)
5. built-in defaults (an empty mapping; each consumer owns its defaults)

A path given explicitly (1 or 2) that does not exist is an error, not a
silent fall-through to the next scope.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping, Optional

import scitex_logging as _logging
import yaml

#: Environment variable naming an explicit config file.
ENV_CONFIG = "SCITEX_SECURITY_CONFIG"

#: Canonical config filename inside a ``.scitex/security/`` scope.
CONFIG_FILENAME = "config.yaml"

_logger = _logging.getLogger(__name__)


class ConfigError(Exception):
    """The selected config file is missing or is not a YAML mapping."""


def git_root_above(start: Path, *, require_dir: bool = False) -> Optional[Path]:
    """Return the nearest directory at or above ``start`` holding ``.git``.

    A directory this process may not search (a service account below
    another user's mode-700 home, say) cannot be inspected; it is treated
    as holding no ``.git`` and the walk goes on to its parents, instead of
    failing on the ``PermissionError`` pathlib raises there.

    Parameters
    ----------
    start : Path
        First directory to inspect (normally an absolute, resolved path).
    require_dir : bool
        Accept only a ``.git`` directory (not a worktree's ``.git`` file).

    Returns
    -------
    Path or None
        The repository root, or ``None`` when no inspectable ancestor has one.
    """
    for parent in [start, *start.parents]:
        marker = parent / ".git"
        try:
            found = marker.is_dir() if require_dir else marker.exists()
        except OSError as exc:
            _logger.debug("skipping unreadable directory %s: %s", parent, exc)
            continue
        if found:
            return parent
    return None


def cwd_or_none() -> Optional[Path]:
    """The resolved current directory, or ``None`` if it cannot be read
    (deleted, or not searchable by this process)."""
    try:
        return Path.cwd().resolve()
    except OSError as exc:
        _logger.debug("current directory unreadable, no project scope: %s", exc)
        return None


def _project_config(cwd: Optional[Path]) -> Optional[Path]:
    root = git_root_above(cwd) if cwd is not None else None
    if root is None:
        return None
    return root / ".scitex" / "security" / CONFIG_FILENAME


def _readable_file(path: Path) -> bool:
    """``path.is_file()``, but a file below a directory this process may
    not search counts as absent (the next scope applies)."""
    try:
        return path.is_file()
    except OSError as exc:
        _logger.debug("skipping unreadable config %s: %s", path, exc)
        return False


def _user_config(environ: Mapping[str, str]) -> Path:
    # One user-side root: $SCITEX_SECURITY_HOME, else $SCITEX_DIR/security, else ~/.scitex/security.
    if environ.get("SCITEX_SECURITY_HOME"):
        return Path(environ["SCITEX_SECURITY_HOME"]).expanduser() / CONFIG_FILENAME
    root = environ.get("SCITEX_DIR") or str(Path.home() / ".scitex")
    return Path(root).expanduser() / "security" / CONFIG_FILENAME


def find_config_path(
    explicit: "str | os.PathLike[str] | None" = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
    cwd: Optional[Path] = None,
) -> Optional[Path]:
    """Return the config file the precedence chain selects, or ``None``.

    Parameters
    ----------
    explicit : path-like, optional
        Highest-precedence path (e.g. a ``--config`` argument).
    environ : mapping, optional
        Environment to read ``$SCITEX_SECURITY_CONFIG`` / ``$SCITEX_DIR``
        from (defaults to ``os.environ``).
    cwd : Path, optional
        Directory the project-scope search starts from (defaults to cwd).

    Raises
    ------
    ConfigError
        If an explicit or ``$SCITEX_SECURITY_CONFIG`` path does not exist.
    """
    env = os.environ if environ is None else environ
    for given in (explicit, env.get(ENV_CONFIG)):
        if given:
            path = Path(given).expanduser()
            if not path.is_file():
                raise ConfigError(f"config file not found: {path}")
            return path
    project = _project_config(cwd.resolve() if cwd is not None else cwd_or_none())
    if project is not None and _readable_file(project):
        return project
    user = _user_config(env)
    return user if user.is_file() else None


def is_project_config(
    path: Optional[Path],
    explicit: "str | os.PathLike[str] | None" = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
) -> bool:
    """Whether ``path`` (from :func:`find_config_path`) came from the current checkout.

    ``False`` when it was named explicitly, by ``--config`` or by
    ``$SCITEX_SECURITY_CONFIG``, or when it is the user's own file (a home
    directory may itself be a repository).
    """
    env = os.environ if environ is None else environ
    if path is None or explicit or env.get(ENV_CONFIG):
        return False
    return path.resolve() != _user_config(env).resolve()


def load_config(
    explicit: "str | os.PathLike[str] | None" = None,
    *,
    environ: Optional[Mapping[str, str]] = None,
    cwd: Optional[Path] = None,
) -> dict:
    """Load the scitex-security config selected by the precedence chain.

    Returns an empty dict when no config file exists (defaults apply).

    Example
    -------
    >>> cfg = load_config()                      # doctest: +SKIP
    >>> cfg.get("redact", {}).get("gitleaks_config")  # doctest: +SKIP
    """
    path = find_config_path(explicit, environ=environ, cwd=cwd)
    if path is None:
        return {}
    data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"config file is not a YAML mapping: {path}")
    return data


def config_section(config: Mapping[str, Any], name: str) -> dict:
    """Return ``config[name]`` as a dict (empty when absent).

    Raises
    ------
    ConfigError
        If the section exists but is not a mapping.
    """
    section = config.get(name)
    if section is None:
        return {}
    if not isinstance(section, dict):
        raise ConfigError(f"config section {name!r} is not a mapping")
    return dict(section)


# EOF
