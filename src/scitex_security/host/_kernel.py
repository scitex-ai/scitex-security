"""Is the newest installed kernel the one that runs, and is a restart due?"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from ._system import NOTE, OK, TODO, UNKNOWN, Finding, System, day

# 6.8.0-101-generic, 6.8.0-1021-aws, 6.1.0-18-cloud-amd64, 6.12.43+deb13-amd64
_RELEASE = re.compile(r"^(?P<abi>\d[\w.+~]*(?:-\d[\w.~]*)?)-(?P<flavour>[a-z][\w.-]*)$")
_MARKERS = ("/run/reboot-required", "/var/run/reboot-required")


@dataclass(frozen=True)
class KernelPackage:
    release: str
    version: str
    flavour: str

    @property
    def order(self) -> tuple[int, ...]:
        abi = self.release[: -len(self.flavour) - 1]
        return tuple(int(n) for n in re.findall(r"\d+", abi))


@dataclass(frozen=True)
class KernelState:
    """What was found out. None means: could not be determined."""

    running: str | None = None
    newest_installed: str | None = None
    is_newest_running: bool | None = None
    restart_needed: bool | None = None
    restart_since: datetime | None = None
    restart_packages: tuple[str, ...] = ()
    booted_at: datetime | None = None


def boot_time(system: System) -> datetime | None:
    text = system.read("/proc/uptime")
    return system.now - timedelta(seconds=float(text.split()[0])) if text else None


def _installed(system: System) -> tuple[list[KernelPackage], bool] | None:
    """``(kernels, a package that brings the next kernel is there)``."""
    listing = "${db:Status-Abbrev}|${Package}|${Version}\\n"
    done = system.run("dpkg-query", "-W", f"-f={listing}", "linux-image-*")
    if done is None or done.returncode not in (0, 1):  # 1: no such package
        return None
    kernels, brings_next = [], False
    for line in done.stdout.splitlines():
        status, _, rest = line.partition("|")
        package, _, version = rest.partition("|")
        if status[1:2] != "i":
            continue
        name = package.removeprefix("linux-image-").removeprefix("unsigned-")
        name = name.removesuffix("-unsigned")
        match = _RELEASE.match(name)
        if match:
            kernels.append(KernelPackage(name, version, match["flavour"]))
        elif not name[:1].isdigit():
            brings_next = True  # linux-image-generic, linux-image-amd64
    return kernels, brings_next


def _running_build(system: System, flavour: str) -> str | None:
    """Package version of the kernel in memory, as the kernel itself states it."""
    signature = (system.read("/proc/version_signature") or "").split()  # Ubuntu
    if len(signature) > 1:
        return signature[1].removesuffix(f"-{flavour}")
    match = re.search(r" Debian (\S+) \(", system.read("/proc/version") or "")
    return match[1] if match else None


def _is_same_build(one: str, other: str) -> bool:
    """A signed package may carry ``+1`` behind the version of its kernel."""
    return re.sub(r"\+\d+$", "", one) == re.sub(r"\+\d+$", "", other)


def _package_time(system: System, release: str) -> datetime | None:
    for prefix in ("linux-image-", "linux-image-unsigned-"):
        moment = system.changed_at(f"/var/lib/dpkg/info/{prefix}{release}.list")
        if moment:
            return moment
    return None


def _compare(system: System, running: str, booted: datetime | None) -> tuple:
    """``(newest installed, newest is running, since, finding)``."""

    def unknown(why: str, newest: str | None = None) -> tuple:
        text = f"running {running}; {why}"
        head = "cannot tell whether the newest kernel runs"
        return newest, None, None, Finding("kernel", UNKNOWN, text, head)

    match = _RELEASE.match(running)
    found = _installed(system)
    if found is None:
        return unknown("dpkg-query gave no list of the installed kernels")
    kernels = [k for k in found[0] if match and k.flavour == match["flavour"]]
    if not match or not kernels:
        return unknown("no kernel package here belongs to it (own build, container?)")
    current = KernelPackage(running, "", match["flavour"])
    newest = max(kernels, key=lambda k: k.order)
    newer = [k for k in kernels if k.order > current.order]
    if newer:
        times = [t for t in (_package_time(system, k.release) for k in newer) if t]
        text = f"running {running}, but {newest.release} is installed"
        if times and booted and max(times) < booted:
            text += (
                f"; the start on {day(booted)} came after that and still took the"
                " old kernel: look at the start menu (GRUB)"
            )
        head = f"runs {running}, not the installed {newest.release}"
        since = min(times, default=None)
        return newest.release, False, since, Finding("kernel", TODO, text, head)
    if newest.order < current.order:
        return unknown("its package is no longer installed", newest.release)
    build = _running_build(system, current.flavour)
    if build and not _is_same_build(build, newest.version):
        text = f"running {running} built as {build}; {newest.version} is installed"
        head = f"runs an older build of {running}"
        since = _package_time(system, running)
        return newest.release, False, since, Finding("kernel", TODO, text, head)
    if not found[1]:
        why = (
            "it is the newest installed one, but no package such as"
            " linux-image-generic is there to bring newer ones"
        )
        return unknown(why, newest.release)
    text = f"running {running}, the newest installed kernel"
    return newest.release, True, None, Finding("kernel", OK, text)


def check_kernel(system: System) -> tuple[KernelState, list[Finding]]:
    booted = boot_time(system)
    running = (system.read("/proc/sys/kernel/osrelease") or "").strip() or None
    is_wsl = bool(running and "microsoft" in running.lower())
    newest, is_newest, since = None, None, None
    if running is None:
        text = "the running kernel could not be read"
        finding = Finding("kernel", UNKNOWN, text, text)
    elif is_wsl:
        text = f"running {running}: WSL, the kernel is Windows' matter (wsl --update)"
        finding = Finding("kernel", NOTE, text, "the kernel is Windows' matter (WSL)")
    else:
        newest, is_newest, since, finding = _compare(system, running, booted)
    findings = [finding]

    marked = [t for t in (system.changed_at(m) for m in _MARKERS) if t]
    names = "\n".join(system.read(f"{m}.pkgs") or "" for m in _MARKERS).split()
    packages = tuple(dict.fromkeys(names))
    if marked or is_newest is False:
        needed = True
        # Every package rewrites the marker, so its time is that of the latest
        # request; an earlier one may be forgotten. Hence "at least".
        since = min([*marked, *([since] if since else [])], default=None)
        head = "restart needed" + (f" since at least {day(since)}" if since else "")
        text = head + (f", asked for by {', '.join(packages)}" if packages else "")
        findings.append(Finding("restart", TODO, text, head))
    elif is_newest or is_wsl:
        needed = False
        findings.append(Finding("restart", OK, "no restart is asked for"))
    else:
        needed, text = None, "no package asks for one, but the kernel is not judged"
        findings.append(Finding("restart", UNKNOWN, text))
    if booted:
        text = f"up {system.age_days(booted):.1f} days, since {day(booted)}"
        findings.append(Finding("uptime", NOTE, text))
    state = KernelState(running, newest, is_newest, needed, since, packages, booted)
    return state, findings
