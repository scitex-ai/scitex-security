#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_release.py

"""Confirm, sign and install a checked manifest; send a kept bundle again.

The last part of ``add``, ``approve``, ``put`` and ``remove``: once the
candidate manifest is checked, :func:`confirm_install` asks for the typed
word and :func:`sign_and_install` signs, installs on every host and logs
the outcome. When a host fails, the signed bundle is kept and
:func:`install_bundle` (``credentials install-bundle``) sends the same
bytes with the same signature to the hosts that miss it. No new decision
is signed there, so it can be repeated until every host has the change.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import json
import os
import tempfile
from pathlib import Path
from typing import Callable, Mapping, Optional

from .._rotate import _bundle as bundles
from .._rotate import _crypto as crypto
from .._rotate._common import Abort, say, sha256
from .._rotate._install import install_all, is_unfinished
from .._rotate._logic import is_later_generation
from .._rotate._settings import RotateSettings

CONFIRM_WORD = "install"


def log_decision(path: "str | os.PathLike[str]", record: Mapping) -> None:
    """Append one JSON line to a 0600 log in a 0700 directory (no values, symlinks refused)."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(dict(record), sort_keys=True) + "\n")
    os.chmod(path, 0o600)


def confirm_install(
    cfg: RotateSettings,
    record: Mapping,
    what: str,
    *,
    yes: bool = False,
    confirm: Optional[Callable[[str], str]] = None,
) -> None:
    """Require the typed word (or ``yes``) and log the decision; abort otherwise.

    The word is read from the controlling terminal, never from stdin.
    """
    if yes:
        how = "--yes"
        say("confirmed by --yes (logged)")
    else:
        ask = confirm or crypto.read_confirmation
        try:
            answer = ask(f"Type '{CONFIRM_WORD}' to {what}: ")
        except Abort:
            log_decision(cfg.decision_log, dict(record, decision="refused-no-terminal"))
            raise
        if answer.strip() != CONFIRM_WORD:
            log_decision(cfg.decision_log, dict(record, decision="declined"))
            raise Abort("not confirmed; nothing signed or installed")
        how = "typed"
    log_decision(cfg.decision_log, dict(record, decision="install", confirmed_by=how))


def sign_and_install(
    cfg: RotateSettings,
    record: Mapping,
    work_name: str,
    *,
    mode: str,
    name: str,
    base: bytes,
    manifest: bytes,
    cipher: Optional[bytes] = None,
    sign: Callable = crypto.sign,
    install: Callable = install_all,
) -> int:
    """Sign ``manifest``, install it on every host and log the outcome. Returns 0 or 1."""
    try:
        if is_later_generation(json.loads(base), json.loads(manifest)):
            raise Abort(
                "the installed manifest is of a later time than this host's clock; "
                "correct the clock (nothing signed)"
            )
        work = crypto.expand(cfg.runtime_dir) / work_name
        work.mkdir(mode=0o700, parents=True)
        if cipher is not None:
            (work / name).write_bytes(cipher)
            os.chmod(work / name, 0o600)
        sig = sign(cfg, work, manifest)
        say("manifest.json.sig sha256:", sha256(sig))
        bundle = bundles.write_bundle(
            cfg,
            work,
            mode=mode,
            name=name,
            old_name=name,
            reference=str(cfg.reference_payload),
            base=base,
            manifest=manifest,
            sig=sig,
        )
    except Exception as exc:
        failed = dict(
            record, decision="failed-before-install", error=type(exc).__name__
        )
        log_decision(cfg.decision_log, failed)
        raise
    return _install(cfg, record, work, bundle, install)


def _install(cfg, record, work, bundle, install, hosts=None, kept=None) -> int:
    """Install ``bundle`` from ``work`` on ``hosts`` (default: all), log and report it.

    ``kept`` is the directory that remains afterwards (default: ``work``).
    """
    kept = kept or work
    target = cfg if hosts is None else dataclasses.replace(cfg, hosts=hosts)
    results = install(target, work, kept.name, bundle.files)
    for host, result in results.items():
        say(f"{host}: {result}")
    log_decision(cfg.decision_log, dict(record, decision="installed", results=results))
    if is_unfinished(cfg, results):
        bundles.report_unfinished(cfg, kept, bundle, results)
        return 1
    return 0


def install_bundle(
    cfg: RotateSettings,
    directory: "str | os.PathLike[str]",
    *,
    dry_run: bool = False,
    yes: bool = False,
    confirm: Optional[Callable[[str], str]] = None,
    signer_available: Callable = crypto.signer_available,
    install: Callable = install_all,
    now: Optional[_dt.datetime] = None,
) -> int:
    """Send the kept, already signed bundle to the hosts that miss it.

    Only a host that holds the manifest the bundle was built on, or an
    incomplete pair of it, gets it; the word is asked for these. A host that
    has it is verified again, and goes back to its newest earlier signed
    manifest when that fails. Other hosts are contacted only once the
    controller has, or had, this manifest. ``directory`` is only read: the
    files are checked in, and sent from, a private copy. Returns 0 when no
    host misses the bundle any more, else 1.
    """
    kept = Path(directory).expanduser().resolve()
    if not signer_available(cfg):
        raise Abort("run install-bundle on the controller")
    runtime = crypto.expand(cfg.runtime_dir)
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="install-bundle-", dir=runtime) as private:
        work = Path(private)
        bundles.copy_bundle(kept, work)
        bundle = bundles.read_bundle(cfg, work)
        if yes and bundle.mode in ("new", "add"):
            raise Abort("a new entry always needs the typed word; run without --yes")
        return _send(cfg, kept, work, bundle, dry_run, yes, confirm, install, now)


def _send(cfg, kept, work, bundle, dry_run, yes, confirm, install, now) -> int:
    """Send ``bundle``, checked in the private directory ``work``, copied from ``kept``."""
    say("bundle:", bundle.mode, bundle.name, "| manifest:", bundle.manifest_sha256[:12])
    states = bundles.host_states(cfg, bundle)
    for host, (state, digest) in states.items():
        say(f"{host}: {state} ({digest})")
    unfit = (bundles.OTHER, bundles.UNKNOWN, bundles.ABSENT)
    if states[cfg.controller][0] in unfit:
        raise Abort("the controller's manifest does not fit this bundle; nothing sent")

    def holding(*wanted):
        return [h for h, (state, _) in states.items() if state in wanted]

    missing = holding(bundles.PREVIOUS, bundles.MIXED, bundles.TORN)
    present = holding(bundles.NEW)
    odd = holding(bundles.OTHER, bundles.UNKNOWN)
    if odd:
        say("not written to (see above):", ", ".join(odd))
    say("hosts that miss this bundle:", ", ".join(missing) or "none")
    if present:
        say("hosts to verify again:", ", ".join(present))
    if dry_run:
        say("DRY-RUN complete: nothing installed")
        return 0
    if not missing and not present:
        return 1 if odd else 0
    stamp = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    record = {
        "at": stamp,
        "mode": "install-bundle",
        "bundle": kept.name,
        "payload": bundle.name,
        "manifest_sha256": bundle.manifest_sha256,
        "hosts": missing,
        "verified_again": present,
    }
    if missing:
        what = f"send the signed bundle to {', '.join(missing)}"
        confirm_install(cfg, record, what, yes=yes, confirm=confirm)
    bundles.write_installer(cfg, work, bundle)
    # On a host that has the bundle, the installer only verifies it.
    hosts = present + missing
    status = _install(cfg, record, work, bundle, install, hosts=hosts, kept=kept)
    return 1 if odd else status


# EOF
