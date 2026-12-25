"""One report on the machine: kernel, restart, updates, support, block files."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, datetime
from pathlib import Path

from ._kernel import KernelState, check_kernel
from ._modules import check_modules
from ._release import SUPPORTED, check_support, read_os_release
from ._system import NOTE, TODO, UNKNOWN, Finding, System
from ._updates import UpdateState, check_updates

_EXIT = {"good": 0, "todo": 1, "unknown": 2, "unsupported": 2}


@dataclass(frozen=True)
class HostReport:
    """The answer. ``status``: good, todo, unknown or unsupported.

    ``kernel`` and ``updates`` hold the facts; a None in them was not
    determined, and ``findings`` says why.
    """

    status: str
    summary: str
    system: str
    checked_at: datetime
    findings: tuple[Finding, ...] = ()
    kernel: KernelState = KernelState()
    updates: UpdateState = UpdateState()
    support_ends_on: date | None = None
    forbidden_modules_present: tuple[str, ...] | None = None

    @property
    def exit_code(self) -> int:
        """0 good, 1 something to do, 2 could not be determined."""
        return _EXIT[self.status]

    def to_dict(self) -> dict:
        """Plain data for JSON; times are ISO 8601 in UTC."""
        return _plain({**asdict(self), "exit_code": self.exit_code})

    def to_text(self) -> str:
        lines = [self.summary]
        if self.findings:
            lines += ["", self.system]
            lines += [f"  {f.level:8}{f.area:10} {f.text}" for f in self.findings]
        return "\n".join(lines)


def _plain(value):
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds")
    return value.isoformat() if isinstance(value, date) else value


def _guarded(area: str, empty, check, *args) -> tuple:
    """Run one check; what cannot be read or understood becomes an unknown."""
    try:
        return check(*args)
    except (OSError, ValueError) as exc:
        head = f"{area} could not be checked"
        return empty, [Finding(area, UNKNOWN, f"{head}: {exc}", head)]


def _summarise(findings: list[Finding]) -> tuple[str, str]:
    def heads(level: str) -> list[str]:
        return [f.headline for f in findings if f.level == level and f.headline]

    todo, unknown = heads(TODO), heads(UNKNOWN)
    if todo:
        rest = f" Not determined: {'; '.join(unknown)}." if unknown else ""
        return "todo", f"Something to do: {'; '.join(todo)}.{rest}"
    if unknown:
        return "unknown", f"Not determined: {'; '.join(unknown)}."
    is_kernel_judged = any(f.area == "kernel" and f.level != NOTE for f in findings)
    kernel = "the newest installed kernel runs, " if is_kernel_judged else ""
    notes = "".join(f" Note: {note}." for note in heads(NOTE))
    return "good", f"Good: {kernel}no security update waits, no restart needed.{notes}"


def check_host(
    root: str | Path = "/", *, program_path: str | None = None
) -> HostReport:
    """Look at this machine; read only, no root, no network.

    *root* names a recorded file tree to look at instead; its answers from
    ``dpkg-query``, ``apt`` and ``apt-config`` come from the directories in
    *program_path* (default: ``$PATH`` for the machine itself, none for a tree).
    """
    system = System(Path(root), program_path)
    release = read_os_release(system)
    name = release.get("PRETTY_NAME") or release.get("ID") or "unknown system"
    if release.get("ID") not in SUPPORTED:
        text = f"Not supported here: {name} (this check knows Ubuntu and Debian)."
        return HostReport("unsupported", text, name, system.now)
    kernel, on_kernel = _guarded("kernel", KernelState(), check_kernel, system)
    updates, on_updates = _guarded("updates", UpdateState(), check_updates, system)
    support_end, on_support = _guarded("support", None, check_support, system, release)
    modules, on_modules = _guarded(
        "modules", None, check_modules, system, kernel.running
    )
    findings = [*on_kernel, *on_modules, *on_updates, *on_support]
    status, summary = _summarise(findings)
    return HostReport(
        status,
        summary,
        name,
        system.now,
        tuple(findings),
        kernel,
        updates,
        support_end,
        modules,
    )
