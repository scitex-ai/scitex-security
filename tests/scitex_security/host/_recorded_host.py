"""A recorded machine: a small file tree and stub programs that really run.

``RecordedHost(tmp_path)`` is worker-01, an Ubuntu 24.04 machine on which
everything is good. A test changes the one thing it is about and calls
``check()``. The versions are invented.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

from scitex_security.host import check_host
from scitex_security.host._system import System

OLD, NEW = "6.8.0-901-generic", "6.8.0-905-generic"
DAY = 86400

UBUNTU = 'PRETTY_NAME="Ubuntu 24.04 LTS"\nID=ubuntu\nVERSION_CODENAME=noble\n'
DEBIAN = 'PRETTY_NAME="Debian 12"\nID=debian\nVERSION_CODENAME=bookworm\n'

_UBUNTU_TABLE = (
    "version,codename,series,created,release,eol,eol-server,eol-esm\n"
    "24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,{end},{end},2099-04-25\n"
)
_APT = """#!/bin/sh
case "$*" in
  *Default-Release*) exec /bin/cat "{folder}/apt-security.txt" ;;
  *) exec /bin/cat "{folder}/apt-all.txt" ;;
esac
"""
_CAT = '#!/bin/sh\nexec /bin/cat "{folder}/{name}.txt"\n'
_LISTING = "Listing...\n"


class RecordedHost:
    def __init__(self, folder: Path):
        self.root = folder / "root"
        self.bin = folder / "bin"
        self.bin.mkdir(parents=True)
        self.write("/etc/os-release", UBUNTU)
        self.support_until("2098-05-31")
        self.runs(NEW)
        self.up_for(days=1)
        self.installed((OLD, "6.8.0-901.901"), (NEW, "6.8.0-905.905"))
        self.write("/proc/modules", "ext4 1000 1 - Live 0x0\n")
        self.write("/etc/modprobe.d/block.conf", "install oddproto /bin/false\n")
        self.lists_refreshed(days_ago=0.5)
        self.pending()
        self.automatic_updates("1", ran_days_ago=0.5)

    # -- files ------------------------------------------------------------

    def write(self, name: str, text: str = "", days_ago: float = 0) -> Path:
        path = self.root / name.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        moment = datetime.now().timestamp() - days_ago * DAY
        os.utime(path, (moment, moment))
        return path

    def runs(self, release: str, signature: str | None = None) -> None:
        self.write("/proc/sys/kernel/osrelease", release + "\n")
        abi, _, flavour = release.rpartition("-")
        build = signature or f"{abi}.{abi.rpartition('-')[2]}"
        self.write("/proc/version_signature", f"Ubuntu {build}-{flavour} 6.8.12\n")

    def up_for(self, days: float) -> None:
        self.write("/proc/uptime", f"{days * DAY:.2f} 0.00\n")

    def support_until(self, end: str) -> None:
        self.write("/usr/share/distro-info/ubuntu.csv", _UBUNTU_TABLE.format(end=end))

    def lists_refreshed(self, days_ago: float, index_days_ago: float | None = None):
        index_age = days_ago if index_days_ago is None else index_days_ago
        date = datetime.now(timezone.utc) - timedelta(days=index_age)
        text = f"Suite: noble-security\nDate: {format_datetime(date, usegmt=True)}\n"
        name = "archive.example_ubuntu_dists_noble-security_InRelease"
        self.write(f"/var/lib/apt/lists/{name}", text)
        self.write("/var/lib/apt/periodic/update-success-stamp", days_ago=days_ago)

    def restart_marker(self, days_ago: float, *packages: str) -> None:
        self.write("/run/reboot-required", "restart\n", days_ago)
        self.write("/run/reboot-required.pkgs", "\n".join(packages) + "\n", days_ago)

    # -- programs -----------------------------------------------------------

    def program(self, name: str, script: str) -> None:
        path = self.bin / name
        path.write_text(script.format(folder=self.bin, name=name))
        path.chmod(0o755)

    def installed(self, *kernels: tuple[str, str], extra: str = "", days_ago=2.0):
        rows = ["ii |linux-image-generic|6.8.0-905.905"]
        for release, version in kernels:
            rows.append(f"ii |linux-image-{release}|{version}")
            self.write(
                f"/var/lib/dpkg/info/linux-image-{release}.list", days_ago=days_ago
            )
        (self.bin / "dpkg-query.txt").write_text("\n".join(rows) + "\n" + extra)
        self.program("dpkg-query", _CAT)

    def pending(self, security: str = "", everything: str | None = None) -> None:
        shown = security if everything is None else everything
        (self.bin / "apt-security.txt").write_text(_LISTING + security)
        (self.bin / "apt-all.txt").write_text(_LISTING + shown)
        self.program("apt", _APT)

    def automatic_updates(self, interval: str, ran_days_ago: float) -> None:
        text = f'APT::Periodic "";\nAPT::Periodic::Unattended-Upgrade "{interval}";\n'
        (self.bin / "apt-config.txt").write_text(text)
        self.program("apt-config", _CAT)
        self.write("/usr/bin/unattended-upgrade")
        self.write(
            "/var/lib/apt/periodic/unattended-upgrades-stamp", days_ago=ran_days_ago
        )
        link = self.root / "etc/systemd/system/timers.target.wants"
        link.mkdir(parents=True, exist_ok=True)
        if not (link / "apt-daily-upgrade.timer").is_symlink():
            (link / "apt-daily-upgrade.timer").symlink_to("/lib/no-such.timer")

    # -- asking -------------------------------------------------------------

    def system(self) -> System:
        return System(self.root, str(self.bin))

    def check(self):
        return check_host(self.root, program_path=str(self.bin))


def levels(findings, area: str) -> list[str]:
    """The levels of the findings on *area*."""
    return [f.level for f in findings if f.area == area]
