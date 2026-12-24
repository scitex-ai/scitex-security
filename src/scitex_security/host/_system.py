"""Read-only access to one machine: its files and its own query programs.

Every other module of this package asks here, so nothing else opens a file or
starts a program. Given another *root*, the same questions go to a recorded
file tree; programs then run only when a *program_path* is named, so a tree is
never mixed with facts of the machine at hand.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

#: The four answers a finding can give. ``note`` is information, never a verdict.
OK, NOTE, TODO, UNKNOWN = "ok", "note", "todo", "unknown"

_TIMEOUT_S = 60


@dataclass(frozen=True)
class Finding:
    """One line of the report. *headline* is its part of the summary."""

    area: str
    level: str
    text: str
    headline: str = ""


@dataclass(frozen=True)
class System:
    """The machine (or recorded tree) that is asked."""

    root: Path = Path("/")
    program_path: str | None = None
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def path(self, name: str) -> Path:
        return self.root / name.lstrip("/")

    def read(self, name: str) -> str | None:
        """The text of a file; None when it does not exist.

        Any other failure (no permission) is raised: a file that is there but
        cannot be read must not look like one that is absent.
        """
        try:
            return self.path(name).read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, NotADirectoryError):
            return None

    def changed_at(self, name: str) -> datetime | None:
        """When a file was last written; None when it does not exist."""
        try:
            stamp = self.path(name).stat().st_mtime
        except (FileNotFoundError, NotADirectoryError):
            return None
        return datetime.fromtimestamp(stamp, timezone.utc)

    def age_days(self, moment: datetime) -> float:
        return max(0.0, (self.now - moment).total_seconds() / 86400)

    def run(self, *command: str) -> subprocess.CompletedProcess | None:
        """Run a query program; None when it is missing or gave no answer."""
        search = self.program_path
        if search is None:
            is_live = self.root.resolve() == Path("/")
            search = os.environ.get("PATH", os.defpath) if is_live else ""
        program = shutil.which(command[0], path=search)
        if program is None:
            return None
        try:
            # Fixed read-only queries, argv without a shell.
            return subprocess.run(  # nosec B603
                [program, *command[1:]],
                capture_output=True,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=_TIMEOUT_S,
                env={**os.environ, "PATH": search, "LC_ALL": "C", "LANGUAGE": ""},
            )
        except (OSError, subprocess.TimeoutExpired):
            return None


def day(moment: datetime) -> str:
    """The local date, for people."""
    return moment.astimezone().strftime("%Y-%m-%d")


def count(number: int, thing: str) -> str:
    """``1 update``, ``2 updates``."""
    return f"{number} {thing}" + ("" if number == 1 else "s")
