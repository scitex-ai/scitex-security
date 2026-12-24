#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_discover.py

"""Find the grant keeper deployed on this host: unit, account, venv, paths.

Nothing for the operator to remember: the systemd unit is read with
``systemctl cat`` (``User=``, ``ExecStart=``, ``--socket``, ``Environment=``)
and the account's home comes from the password database. Both the current
names (account ``scitex-security``, unit ``scitex-security-keeper.service``)
and the original ones (``scitex-grants``, ``scitex-security-grants.service``)
are recognised, so a host is found before and after ``keeper migrate-names``.

The parsing is pure (:func:`parse_unit`); :func:`discover` takes the command
runner and the password lookup as arguments so tests need no real host.
"""

from __future__ import annotations

import os
import pwd
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Mapping, Optional, Sequence, Tuple

from ..secret._common import SecretError

#: (exit code, stdout) of one command; tests pass their own.
Runner = Callable[[Sequence[str]], Tuple[int, str]]


@dataclass(frozen=True)
class Names:
    user: str
    unit: str


NEW = Names(user="scitex-security", unit="scitex-security-keeper.service")
OLD = Names(user="scitex-grants", unit="scitex-security-grants.service")
#: Looked for in this order: the current names first.
KNOWN = (NEW, OLD)
EXE_NAME = "scitex-security"

#: ``systemctl cat`` starts every file it shows with ``# /its/path``.
_FILE_HEADER = re.compile(r"^# (/\S+\.(?:service|conf))\s*$")


def run(argv: Sequence[str]) -> Tuple[int, str]:
    """Run ``argv`` (no shell); a missing program is exit 127."""
    try:
        done = subprocess.run(
            list(argv), capture_output=True, text=True, check=False, timeout=60
        )
    except FileNotFoundError:
        return 127, ""
    return done.returncode, done.stdout


@dataclass(frozen=True)
class UnitInfo:
    """What a unit says about the keeper (last assignment wins)."""

    name: str
    user: str = ""
    group: str = ""
    exec_argv: Tuple[str, ...] = ()
    runtime_dir: str = ""
    env: Dict[str, str] = field(default_factory=dict)
    #: (path, text) of every file ``systemctl cat`` showed, drop-ins included.
    files: Tuple[Tuple[str, str], ...] = ()

    @property
    def exec_path(self) -> Optional[Path]:
        return Path(self.exec_argv[0]) if self.exec_argv else None

    @property
    def socket(self) -> Optional[Path]:
        argv = list(self.exec_argv)
        for i, arg in enumerate(argv):
            if arg == "--socket" and i + 1 < len(argv):
                return Path(argv[i + 1])
            if arg.startswith("--socket="):
                return Path(arg.split("=", 1)[1])
        return None


def _split_files(text: str) -> Tuple[Tuple[str, str], ...]:
    files, path, lines = [], None, []
    for line in text.splitlines():
        m = _FILE_HEADER.match(line)
        if m:
            if path is not None:
                files.append((path, "\n".join(lines).strip("\n") + "\n"))
            path, lines = m.group(1), []
        elif path is not None:
            lines.append(line)
    if path is not None:
        files.append((path, "\n".join(lines).strip("\n") + "\n"))
    return tuple(files)


def _env_pairs(value: str) -> Dict[str, str]:
    pairs = {}
    for word in shlex.split(value):
        if "=" in word:
            key, val = word.split("=", 1)
            pairs[key] = val
    return pairs


def parse_unit(text: str, name: str) -> UnitInfo:
    """Read ``systemctl cat NAME`` output (all files, drop-ins override)."""
    values: Dict[str, str] = {}
    env: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";", "[")) or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key == "Environment":
            env = {} if not value else {**env, **_env_pairs(value)}
        elif key in ("User", "Group", "ExecStart", "RuntimeDirectory"):
            values[key] = value  # an empty value resets, as in systemd
    exec_argv: Tuple[str, ...] = ()
    if values.get("ExecStart"):
        argv = shlex.split(values["ExecStart"])
        if argv:
            argv[0] = argv[0].lstrip("@-:+!")
        exec_argv = tuple(argv)
    return UnitInfo(
        name=name,
        user=values.get("User", ""),
        group=values.get("Group", ""),
        exec_argv=exec_argv,
        runtime_dir=values.get("RuntimeDirectory", ""),
        env=env,
        files=_split_files(text),
    )


@dataclass(frozen=True)
class Deployment:
    """Where the keeper of this host is, as found."""

    unit: str
    unit_found: bool
    user: str
    group: str
    home: Path
    exe: Path
    socket: Optional[Path]
    env: Dict[str, str] = field(default_factory=dict)
    unit_info: Optional[UnitInfo] = None

    @property
    def venv(self) -> Path:
        return self.exe.parent.parent

    def environ(self) -> Dict[str, str]:
        """The environment the keeper's own process sees (``sudo -H``)."""
        return {"HOME": str(self.home), **self.env}

    @property
    def security_root(self) -> Path:
        from ..secret._grant_model import security_root

        return security_root(self.environ())

    @property
    def config(self) -> Path:
        given = self.env.get("SCITEX_SECURITY_CONFIG")
        if given:
            return Path(given)
        return self.security_root / "config.yaml"

    def load_config(self) -> dict:
        from .._config import load_config

        if not self.config.is_file():
            return {}
        return load_config(explicit=self.config, environ=self.environ())

    def settings(self):
        """:class:`GrantSettings` as the keeper's process resolves them."""
        from ..secret._grant_model import GrantSettings

        return GrantSettings.load(config=self.load_config(), environ=self.environ())

    def as_dict(self) -> dict:
        return {
            "unit": self.unit,
            "unit_found": self.unit_found,
            "user": self.user,
            "group": self.group,
            "home": str(self.home),
            "venv": str(self.venv),
            "exe": str(self.exe),
            "socket": str(self.socket) if self.socket else None,
            "config": str(self.config),
        }


def find_unit(runner: Runner = run) -> Optional[UnitInfo]:
    for names in KNOWN:
        code, out = runner(["systemctl", "cat", "--no-pager", names.unit])
        if code == 0 and out.strip():
            return parse_unit(out, names.unit)
    return None


def discover(
    runner: Runner = run,
    getpwnam: Callable[[str], object] = pwd.getpwnam,
    exists: Callable[[str], bool] = os.path.exists,
) -> Deployment:
    """The keeper of this host; :class:`SecretError` when there is none."""
    info = find_unit(runner)
    user = info.user if info is not None else ""
    if not user:
        for names in KNOWN:
            try:
                getpwnam(names.user)
            except KeyError:
                continue
            user = names.user
            break
    if not user:
        raise SecretError(
            "no secret keeper on this host: neither "
            + " nor ".join(n.unit for n in KNOWN)
            + " nor an account "
            + " / ".join(n.user for n in KNOWN)
            + " exists"
        )
    try:
        entry = getpwnam(user)
        home = Path(entry.pw_dir)
        default_group = ""
    except KeyError:
        home, default_group = Path("/var/lib") / user, user
    candidates = [
        info.exec_path if info is not None else None,
        Path("/opt") / user / "venv" / "bin" / EXE_NAME,
        home / "venv" / "bin" / EXE_NAME,
    ]
    present = [c for c in candidates if c is not None]
    exe = next((c for c in present if exists(str(c))), present[0])
    unit = (
        info.name
        if info is not None
        else next((n.unit for n in KNOWN if n.user == user), NEW.unit)
    )
    socket = info.socket if info is not None else None
    return Deployment(
        unit=unit,
        unit_found=info is not None,
        user=user,
        group=(info.group if info is not None else "") or default_group or user,
        home=home,
        exe=exe,
        socket=socket or Path("/run") / user / "keeper.sock",
        env=dict(info.env) if info is not None else {},
        unit_info=info,
    )


def env_for(dep: Deployment, environ: Mapping[str, str]) -> Dict[str, str]:
    """``environ`` plus what the keeper's unit sets and its config file,
    so code that loads :class:`GrantSettings` itself sees the keeper's."""
    out = dict(environ)
    out.update(dep.env)
    if dep.config.is_file():
        out.setdefault("SCITEX_SECURITY_CONFIG", str(dep.config))
    # Talk to the running service (its socket is on its command line, not
    # necessarily in its config) rather than open a second keeper here.
    if dep.socket is not None and _is_socket(dep.socket):
        out.setdefault("SCITEX_SECURITY_GRANTS_SOCKET", str(dep.socket))
    return out


def _is_socket(path: Path) -> bool:
    import stat

    try:
        return stat.S_ISSOCK(path.stat().st_mode)
    except OSError:
        return False


__all__ = [
    "Deployment",
    "KNOWN",
    "NEW",
    "OLD",
    "UnitInfo",
    "discover",
    "env_for",
    "find_unit",
    "parse_unit",
    "run",
]

# EOF
