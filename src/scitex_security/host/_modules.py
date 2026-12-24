"""Kernel modules that a local block file forbids but that are there anyway.

A rule in ``/etc/modprobe.d`` only stops the *next* loading. A module that was
loaded before stays usable until it is removed or the machine restarts.
"""

from __future__ import annotations

import re

from ._system import OK, TODO, UNKNOWN, Finding, System

_BLOCK_DIR = "/etc/modprobe.d"
# "install NAME /bin/false": loading runs a program that does nothing or fails.
_REFUSES = re.compile(r"(^|[/\s;'\"])(false|true|exit\s+[1-9]\d*)['\"]?$")


def _plain(name: str) -> str:
    return name.replace("-", "_")


def forbidden_modules(system: System) -> dict[str, tuple[str, str]]:
    """``{module: (kind of rule, file name)}`` of the local block files."""
    rules: dict[str, tuple[str, str]] = {}
    for path in sorted(system.path(_BLOCK_DIR).glob("*.conf")):
        text = system.read(f"{_BLOCK_DIR}/{path.name}") or ""
        for line in text.replace("\\\n", " ").splitlines():
            words = line.split(None, 2)
            if len(words) == 3 and words[0] == "install":
                if _REFUSES.search(words[2].strip()):
                    rules[_plain(words[1])] = ("install", path.name)
            elif len(words) > 1 and words[0] == "blacklist":
                rules.setdefault(_plain(words[1]), ("blacklist", path.name))
    return rules


def check_modules(
    system: System, running: str | None
) -> tuple[tuple[str, ...] | None, list[Finding]]:
    """``(forbidden modules that are present, findings)``."""
    loaded_text = system.read("/proc/modules")
    rules = forbidden_modules(system)
    if loaded_text is None:
        head = "loaded kernel modules are unknown"
        return None, [Finding("modules", UNKNOWN, f"{head}: no /proc/modules", head)]
    loaded = {line.split()[0] for line in loaded_text.splitlines() if line.strip()}
    builtin_text = system.read(f"/lib/modules/{running}/modules.builtin") or ""
    builtin = {
        _plain(line.rsplit("/", 1)[-1].removesuffix(".ko"))
        for line in builtin_text.splitlines()
    }
    present, findings = [], []
    for name, (kind, file) in sorted(rules.items()):
        if name in loaded:
            why = "is loaded; the block holds after it is removed or after a restart"
        elif name in builtin and kind == "install":
            # Distributions blacklist some built-in names; that is no wish to
            # be without them, so only the stricter rule counts here.
            why = "is part of this kernel; a block file cannot keep it out"
        else:
            continue
        present.append(name)
        text = f"{name}, forbidden in {_BLOCK_DIR}/{file}, {why}"
        head = f"the forbidden kernel module {name} is in use"
        findings.append(Finding("modules", TODO, text, head))
    if not present:
        findings.append(Finding("modules", OK, "no forbidden kernel module is loaded"))
    return tuple(present), findings
