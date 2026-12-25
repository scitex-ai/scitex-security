"""Which system this is, and how long its release gets security updates."""

from __future__ import annotations

import csv
from datetime import date

from ._system import NOTE, OK, TODO, Finding, System, count

SUPPORTED = ("ubuntu", "debian")
_SOON_DAYS = 90


def read_os_release(system: System) -> dict[str, str]:
    text = system.read("/etc/os-release") or system.read("/usr/lib/os-release") or ""
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line)
    return {key.strip(): value.strip().strip("\"'") for key, value in pairs}


def support_end(system: System, release: dict[str, str]) -> date | None:
    """End of the free security updates, from the package ``distro-info-data``.

    None when that table is not installed or does not know the release.
    """
    table = system.read(f"/usr/share/distro-info/{release.get('ID')}.csv")
    series = release.get("VERSION_CODENAME")
    for row in csv.DictReader((table or "").splitlines()):
        if series and row.get("series") == series:
            # Ubuntu: eol-server; Debian: eol-lts, after the security team's eol.
            end = row.get("eol-server") or row.get("eol-lts") or row.get("eol")
            return date.fromisoformat(end) if end else None
    return None


def check_support(
    system: System, release: dict[str, str]
) -> tuple[date | None, list[Finding]]:
    end = support_end(system, release)
    if end is None:
        text = "end of support is not known here (package distro-info-data)"
        return None, [Finding("support", NOTE, text, text)]
    left = (end - system.now.astimezone().date()).days
    if left < 0:
        text = f"free security updates for this release ended on {end}"
        return end, [Finding("support", TODO, text, "the release is out of support")]
    if left <= _SOON_DAYS:
        text = f"free security updates end on {end}, in {count(left, 'day')}"
        return end, [Finding("support", NOTE, text, text)]
    return end, [Finding("support", OK, f"security updates until {end}")]
