"""Waiting updates by the package lists on this machine; nothing is downloaded."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime

from ._system import NOTE, OK, TODO, UNKNOWN, Finding, System, count, day

#: Older package lists say nothing about today's security updates.
MAX_LIST_AGE_DAYS = 3
#: The archive writes its security index almost daily. One this old, although
#: the lists were refreshed, points to a security source that fails to load.
_MAX_INDEX_AGE_DAYS = 21
_SHOWN = 8

_PERIODIC = "/var/lib/apt/periodic"
_TIMER = "/etc/systemd/system/{}apt-daily-upgrade.timer"
# Keeps apt from writing its cache, also for root.
_NO_CACHE = ("-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=")
# A security update can hide behind a newer ordinary one. Preferring the
# security suites makes apt name the security version.
_SECURITY_FIRST = ("-o", "APT::Default-Release=/-security$/")
_LINE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<suites>\S+) (?P<new>\S+) \S+ "
    r"\[upgradable from: (?P<old>[^\]]+)\]"
)


@dataclass(frozen=True)
class Update:
    package: str
    installed: str
    available: str


@dataclass(frozen=True)
class UpdateState:
    """What was found out. None means: could not be determined."""

    lists_refreshed_at: datetime | None = None
    lists_age_days: float | None = None
    security_updates: tuple[Update, ...] | None = None
    other_updates: tuple[Update, ...] | None = None
    unattended_upgrades: bool | None = None
    unattended_last_run: datetime | None = None


def _newest(*moments: datetime | None) -> datetime | None:
    return max((m for m in moments if m), default=None)


def _security_index_date(system: System) -> datetime | None:
    """The date the archive wrote into the newest security index held here."""
    folder = "/var/lib/apt/lists"
    dates = []
    for path in system.path(folder).glob("*-security_*Release"):
        text = system.read(f"{folder}/{path.name}") or ""
        match = re.search(r"^Date: (.+)$", text, re.MULTILINE)
        if match:
            dates.append(parsedate_to_datetime(match[1].replace("UTC", "+0000")))
    return _newest(*dates)


def _check_lists(system: System) -> tuple[datetime | None, Finding]:
    """When the lists were refreshed. Without a record of it, the security
    index's own date stands in: the refresh cannot be older than that."""
    index = _security_index_date(system)
    known = index and _newest(
        system.changed_at(f"{_PERIODIC}/update-success-stamp"),
        system.changed_at(f"{_PERIODIC}/update-stamp"),
    )
    known = known or index
    if known is None:
        head = "no security index in the package lists"
        text = f"{head}: never refreshed, or no security source"
        return None, Finding("lists", TODO, text, head)
    age = system.age_days(known)
    if age > MAX_LIST_AGE_DAYS:
        head = f"the package lists are {age:.0f} days old"
        text = f"{head} ({day(known)}): refresh them (apt update)"
        return known, Finding("lists", TODO, text, head)
    if system.age_days(index) > _MAX_INDEX_AGE_DAYS:
        head = f"the security index is from {day(index)}"
        text = f"{head} although the lists are fresh: does its source still load?"
        return known, Finding("lists", TODO, text, head)
    return known, Finding("lists", OK, f"package lists refreshed {day(known)}")


def _upgradable(system: System, *options: str) -> dict | None:
    """``{name: (update, is security)}``; None when apt gave no answer."""
    done = system.run("apt", *_NO_CACHE, *options, "list", "--upgradable")
    if done is None or done.returncode:
        return None
    found = {}
    for match in filter(None, map(_LINE.match, done.stdout.splitlines())):
        is_security = any(s.endswith("-security") for s in match["suites"].split(","))
        update = Update(match["name"], match["old"], match["new"])
        found[match["name"]] = (update, is_security)
    return found


def _names(updates: tuple[Update, ...]) -> str:
    shown = [f"{u.package} {u.available}" for u in updates[:_SHOWN]]
    if len(updates) > _SHOWN:
        shown.append(f"and {len(updates) - _SHOWN} more")
    return ", ".join(shown)


def _check_pending(system: System, are_lists_good: bool) -> tuple:
    """``(security, others, findings)``."""
    preferred = _upgradable(system, *_SECURITY_FIRST)
    everything = _upgradable(system)
    if preferred is None or everything is None:
        head = "waiting security updates are unknown"
        text = f"{head}: apt is missing, or has no answer from its lists"
        return None, None, [Finding("updates", UNKNOWN, text, head)]
    security = {n: u for n, (u, is_security) in preferred.items() if is_security}
    waiting = tuple(security.values())
    others = tuple(u for n, (u, _) in everything.items() if n not in security)
    findings = []
    if waiting:
        verb = "waits" if len(waiting) == 1 else "wait"
        head = f"{count(len(waiting), 'security update')} {verb}"
        findings.append(Finding("updates", TODO, f"{head}: {_names(waiting)}", head))
    elif are_lists_good:
        findings.append(Finding("updates", OK, "no security update waits"))
    else:
        head = "newer security updates are unknown"
        text = "none waits by these lists, but the lists are not good enough to say so"
        findings.append(Finding("updates", UNKNOWN, text, head))
    if others:
        text = f"{count(len(others), 'other update')} not marked as security"
        findings.append(Finding("updates", NOTE, text))
    kernels = tuple(u for u in others if u.package.startswith("linux-image-"))
    if kernels:
        text = f"a newer kernel is offered, not marked as security: {_names(kernels)}"
        findings.append(Finding("updates", NOTE, text))
    return waiting, others, findings


def _check_unattended(system: System) -> tuple[bool | None, datetime | None, Finding]:
    """Are unattended upgrades on, and did they run lately?"""
    area = "automatic"
    done = system.run("apt-config", "dump")
    if done is None or done.returncode:
        head = "automatic updates are unknown"
        return None, None, Finding(area, UNKNOWN, f"{head}: no apt-config", head)
    values = dict(re.findall(r'^(APT::Periodic::[\w-]+) "(.*)";$', done.stdout, re.M))
    interval = values.get("APT::Periodic::Unattended-Upgrade", "0")
    if interval in ("", "0") or values.get("APT::Periodic::Enable") == "0":
        text = "automatic security updates are off"
        return False, None, Finding(area, NOTE, text, text)
    last = _newest(
        system.changed_at(f"{_PERIODIC}/unattended-upgrades-stamp"),
        system.changed_at(f"{_PERIODIC}/upgrade-stamp"),
    )
    masked = system.path(_TIMER.format(""))
    problem = None
    if not system.path("/usr/bin/unattended-upgrade").exists():
        problem = "the program unattended-upgrade is not installed"
    elif masked.is_symlink() and str(masked.readlink()) == "/dev/null":
        problem = "apt-daily-upgrade.timer is masked"
    elif not system.path(_TIMER.format("timers.target.wants/")).is_symlink():
        problem = "apt-daily-upgrade.timer is not enabled"
    if problem:
        head = "automatic updates are set but cannot run"
        return False, last, Finding(area, TODO, f"{head}: {problem}", head)
    if last is None:
        head = "no record of an automatic update run"
        return True, None, Finding(area, UNKNOWN, f"on, but {head}", head)
    days = int(interval) if interval.isdigit() else 1
    if system.age_days(last) > days + 2:
        head = f"automatic updates last ran on {day(last)}"
        return True, last, Finding(area, TODO, f"on, but {head}", head)
    text = f"automatic updates are on, last run {day(last)}"
    return True, last, Finding(area, OK, text)


def check_updates(system: System) -> tuple[UpdateState, list[Finding]]:
    refreshed, lists = _check_lists(system)
    security, others, pending = _check_pending(system, lists.level == OK)
    is_on, last, automatic = _check_unattended(system)
    age = None if refreshed is None else round(system.age_days(refreshed), 1)
    state = UpdateState(refreshed, age, security, others, is_on, last)
    return state, [*pending, lists, automatic]
