#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_put_many.py

"""New values for several payloads in one sitting: typed hidden, tested, one ``install``.

The order keeps a sitting short and a mistake harmless:

1. every entry is checked, and every host must hold the controller's
   manifest, before anything is typed;
2. each value is typed twice on the terminal and tested once at the mail
   server. A refused value is asked for again; after ``max_refusals``
   refusals in the whole run nothing more is tested, because a provider may
   lock the address. The values accepted so far are kept;
3. the word is typed once for the list of accepted entries;
4. each entry is then approved exactly like :func:`put_value` does it, one
   signed manifest per entry. The first host that fails stops the run, and
   the entries that are not done are named.

The values live only in this process's memory.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as _dt
import os
import signal
import subprocess
from typing import Callable, Dict, Optional, Sequence

from .._rotate import _crypto as crypto
from .._rotate._bundle import _state_probe
from .._rotate._common import Abort, say, sha256
from .._rotate._install import _exec
from .._rotate._settings import RotateSettings
from ._check import AUTH_FAIL, OK, CheckResult
from ._mutate import _stamp, put_value
from ._release import CONFIRM_WORD, confirm_install

#: Tests one value at its server(s): ``(payload name, value) -> results``.
Check = Callable[[str, str], Sequence[CheckResult]]


def leave_out(cfg: RotateSettings, without: Sequence[str]) -> RotateSettings:
    """Settings in which the hosts ``without`` are skipped, not contacted."""
    for host in without:
        if host not in cfg.hosts or host == cfg.controller:
            raise Abort(f"--without {host}: not a host that can be left out")
    skipped = {**cfg.skipped_hosts, **{h: "left out of this run" for h in without}}
    hosts = [h for h in cfg.hosts if h not in without]
    return dataclasses.replace(cfg, hosts=hosts, skipped_hosts=skipped)


def usable_names(
    cfg: RotateSettings, names: Sequence[str], reference: Optional[str] = None
) -> RotateSettings:
    """Settings for putting ``names``; aborts if one of them cannot be put."""
    if len(set(names)) != len(names):
        raise Abort("a payload is named twice")
    if reference:
        cfg = dataclasses.replace(cfg, reference_payload=reference)
    if not cfg.reference_payload:
        raise Abort("rotate_credential.reference_payload is required")
    payloads = crypto.installed_manifest(cfg).get("payloads") or {}
    if cfg.reference_payload not in payloads:
        raise Abort(f"{cfg.reference_payload}: not in the installed manifest")
    if cfg.reference_payload in names:
        raise Abort(
            f"{cfg.reference_payload} is the reference payload and cannot approve "
            "itself; name another entry with --reference"
        )
    for name in names:
        if (payloads.get(name) or {}).get("kind") not in cfg.approvable_kinds:
            raise Abort(f"{name}: not an approvable entry of the installed manifest")
    return cfg


def hosts_behind(cfg: RotateSettings, execute: Callable = _exec) -> Dict[str, str]:
    """Hosts that do not hold the controller's manifest or do not answer, with the reason."""
    want = sha256(crypto.installed_manifest_bytes(cfg))
    behind = {}
    for host in cfg.hosts:
        try:
            proc = execute(cfg, host, _state_probe(cfg))
        except (OSError, subprocess.TimeoutExpired):
            behind[host] = "no answer"
            continue
        lines = proc.stdout.decode(errors="replace").splitlines()
        held = [line.split()[0] for line in lines if line.endswith("  manifest.json")]
        if proc.returncode or not held:
            behind[host] = "no answer" if proc.returncode else "no manifest"
        elif held[0] != want:
            behind[host] = f"holds another manifest ({held[0][:12]})"
    return behind


def _typed_twice(name: str, ask: Callable[[str], str], tries: int = 3) -> str:
    for _ in range(tries):
        value = ask(f"New value for {name} (hidden): ")
        if ask("The same value again: ") == value:
            return value
        say(f"{name}: the two values differ; once more")
    raise Abort(f"{name}: the two values differed {tries} times")


def ask_values(
    names: Sequence[str],
    check: Optional[Check],
    ask: Callable[[str], str] = crypto.read_hidden,
    max_refusals: int = 2,
) -> Dict[str, str]:
    """Ask for each value and keep the ones their server accepts.

    A refused value is asked for again. After ``max_refusals`` refusals in
    the whole run, or when a server cannot be asked, nothing more is asked
    or tested; the values accepted so far are returned.
    """
    accepted: Dict[str, str] = {}
    refusals = 0
    for name in names:
        while name not in accepted:
            value = _typed_twice(name, ask)
            results = list(check(name, value)) if check else []
            for result in results:
                say(result.line())
            if all(r.result == OK for r in results):
                accepted[name] = value
                continue
            if not any(r.result == AUTH_FAIL for r in results):
                say("the server could not be asked; no more values are tested")
                return accepted
            refusals += 1
            if refusals >= max_refusals:
                say(
                    f"{refusals} values refused; no more values are tested, "
                    "because the provider may lock this address"
                )
                return accepted
            say(f"{name}: refused by the server; type the value again")
    return accepted


@contextlib.contextmanager
def _not_interrupted():
    """Ignore Ctrl-C, TERM and a closed window while hosts are written."""
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    before = {s: signal.signal(s, signal.SIG_IGN) for s in signals}
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


def _keep_for_pr(cfg: RotateSettings, stamp: str, ciphers: Dict[str, bytes]) -> None:
    """Put the installed ciphertext files into one directory and name it."""
    folder = crypto.expand(cfg.runtime_dir) / f"put-several-{stamp}"
    folder.mkdir(mode=0o700, parents=True)
    for name, cipher in ciphers.items():
        (folder / name).write_bytes(cipher)
        os.chmod(folder / name, 0o600)
    say(f"encrypted files for the payload repository ({len(ciphers)}):", folder)


def put_values(
    cfg: RotateSettings,
    names: Sequence[str],
    *,
    check: Optional[Check] = None,
    reference: Optional[str] = None,
    without: Sequence[str] = (),
    dry_run: bool = False,
    ask: Callable[[str], str] = crypto.read_hidden,
    confirm: Optional[Callable[[str], str]] = None,
    encrypt: Callable = crypto.encrypt_same_recipients,
    behind: Callable[[RotateSettings], Dict[str, str]] = hosts_behind,
    now: Optional[_dt.datetime] = None,
    **put_kwargs,
) -> int:
    """Put a typed value for each of ``names`` with one confirmation. Returns an exit status.

    0: every named entry is installed. 1: an entry was not accepted by its
    server, or a host failed; what is missing is named. ``without`` names
    hosts that are not contacted, for example a laptop that is switched off.
    """
    names, without = list(names), sorted(set(without))
    cfg = usable_names(leave_out(cfg, without), names, reference)
    late = behind(cfg)
    if late:
        listed = "; ".join(f"{host}: {why}" for host, why in late.items())
        raise Abort(
            f"not every host is ready, nothing asked ({listed}). "
            "Repair it, or leave it out with --without HOST"
        )
    values = ask_values(names, check, ask)
    todo = list(values)
    if not todo:
        raise Abort("no value was accepted; nothing signed")
    left = ", ".join(n for n in names if n not in values)
    if left:
        say(f"left out, unchanged: {left}")
    ciphers: Dict[str, bytes] = {}

    def put_one(name, **kw):
        def keep(settings, plain, ref):
            ciphers[name] = encrypt(settings, plain, ref)
            return ciphers[name]

        return put_value(cfg, name, values.pop(name), encrypt=keep, now=now, **kw)

    if dry_run:
        for name in todo:
            put_one(name, dry_run=True, **put_kwargs)
        return 1 if left else 0
    record = {"at": _stamp(now), "mode": "put-several", "payloads": todo}
    what = f"sign and install {len(todo)} new value(s) fleet-wide ({', '.join(todo)})"
    confirm_install(cfg, record, what, confirm=confirm)
    failed = None
    with _not_interrupted():
        for name in todo:
            # The word was typed once, for the whole list.
            if put_one(name, confirm=lambda prompt: CONFIRM_WORD, **put_kwargs):
                failed = name
                break
    _keep_for_pr(cfg, record["at"], ciphers)
    if without:
        say(
            f"not contacted: {', '.join(without)}. Later, one install-bundle per "
            "approve-* directory above, oldest first"
        )
    if failed:
        rest = ", ".join(todo[todo.index(failed) + 1 :]) or "none"
        say(f"STOPPED at {failed}; not started: {rest}")
        return 1
    say(f"installed: {', '.join(todo)} | left out: {left or 'none'}")
    return 1 if left else 0


# EOF
