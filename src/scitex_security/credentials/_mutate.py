#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_mutate.py

"""Put a new value for an existing payload, or remove payloads, through the signed manifest.

``put``: the value arrives on stdin (never argv, environment or a file of
ours), is encrypted to the same host recipients as the reference payload
with an exact round-trip check, and is then approved exactly like
:func:`approve_ciphertext` (hash replacement + new generation, signed,
installed fleet-wide). The value lives only in this process's memory.

``remove``: the installed manifest without the named entries plus a new
generation, signed and installed; each host re-checks that exactly those
entries went away and that the reference payload still verifies.
Ciphertext files and loaders that mention the names are the caller's
next step (a dotfiles PR); mailboxes at the provider are untouched.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
from typing import Callable, Optional, Sequence

from .._rotate import _crypto as crypto
from .._rotate._common import Abort, say, sha256
from .._rotate._install import install_all, render_installer
from .._rotate._settings import RotateSettings
from ._approve import CONFIRM_WORD, approve_ciphertext, log_decision


def _stamp(now: Optional[_dt.datetime]) -> str:
    return (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")


def read_value_stdin(stream) -> str:
    """One value from a binary stream: trailing CR/LF removed; empty, multi-line or NUL refused."""
    raw = stream.read(64 * 1024 + 1)
    if len(raw) > 64 * 1024:
        raise Abort("value on stdin is too long")
    value = raw.rstrip(b"\r\n")
    if not value or b"\n" in value or b"\0" in value:
        raise Abort("stdin must carry exactly one non-empty line")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        raise Abort("value on stdin is not UTF-8") from None


def put_value(
    cfg: RotateSettings,
    name: str,
    value: str,
    *,
    dry_run: bool = False,
    yes: bool = False,
    confirm: Optional[Callable[[str], str]] = None,
    encrypt: Callable = crypto.encrypt_same_recipients,
    now: Optional[_dt.datetime] = None,
    **approve_kwargs,
) -> int:
    """Encrypt ``value`` for ``name`` to the fleet's recipients, then approve it fleet-wide."""
    if not cfg.reference_payload:
        raise Abort("rotate_credential.reference_payload is required")
    entry = (crypto.installed_manifest(cfg).get("payloads") or {}).get(name)
    if not entry or entry.get("kind") not in cfg.approvable_kinds:
        raise Abort(f"{name}: not an approvable entry of the installed manifest")
    reference = (crypto.expand(cfg.payload_dir) / cfg.reference_payload).read_bytes()
    cipher = encrypt(cfg, (value + "\n").encode("utf-8"), reference)
    value = None
    work = crypto.expand(cfg.runtime_dir) / f"put-{name.split('@')[0]}-{_stamp(now)}"
    work.mkdir(mode=0o700, parents=True)
    path = work / name
    path.write_bytes(cipher)
    os.chmod(path, 0o600)
    say("encrypted:", name, sha256(cipher), "->", path)
    return approve_ciphertext(
        cfg,
        name,
        path,
        sha256(cipher),
        dry_run=dry_run,
        yes=yes,
        confirm=confirm,
        now=now,
        **approve_kwargs,
    )


def manifest_without(installed, names: Sequence[str], generation: str, kinds) -> bytes:
    """Candidate manifest: ``names`` removed, ``generation`` bumped."""
    doc = json.loads(json.dumps(installed))
    payloads = doc.get("payloads") or {}
    for name in names:
        entry = payloads.get(name)
        if not entry:
            raise Abort(f"{name}: not in the installed manifest")
        if entry.get("kind") not in kinds or entry.get("kind") == "shell_config":
            raise Abort(f"{name}: kind {entry.get('kind')!r} cannot be removed here")
        del payloads[name]
    if not generation or generation == doc.get("generation"):
        raise Abort("the generation must change")
    doc["generation"] = generation
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def remove_payloads(
    cfg: RotateSettings,
    names: Sequence[str],
    *,
    dry_run: bool = False,
    yes: bool = False,
    confirm: Optional[Callable[[str], str]] = None,
    sign: Callable = crypto.sign,
    install: Callable = install_all,
    now: Optional[_dt.datetime] = None,
) -> int:
    """Sign and install the manifest without ``names``. Returns an exit status."""
    names = sorted(set(names))
    if not names:
        raise Abort("name at least one payload")
    if cfg.reference_payload in names:
        raise Abort("the reference payload cannot be removed")
    installed = crypto.installed_manifest(cfg)
    stamp = _stamp(now)
    generation = (
        f"{stamp}-remove-{len(names)}"  # full UTC second: same-day removals differ
    )
    manifest = manifest_without(
        installed, names, generation, tuple(cfg.approvable_kinds)
    )
    say(
        "candidate manifest sha256:",
        sha256(manifest),
        "| generation:",
        generation,
        "| removing:",
        ", ".join(names),
    )
    record = {
        "at": stamp,
        "mode": "remove",
        "payloads": names,
        "previous_generation": installed.get("generation"),
        "generation": generation,
        "manifest_sha256": sha256(manifest),
    }
    if dry_run:
        log_decision(cfg.decision_log, dict(record, decision="dry-run"))
        say("DRY-RUN complete: nothing signed or installed")
        return 0
    if yes:
        how = "--yes"
    else:
        answer = (confirm or input)(
            f"Type '{CONFIRM_WORD}' to sign and install fleet-wide: "
        )
        if answer.strip() != CONFIRM_WORD:
            log_decision(cfg.decision_log, dict(record, decision="declined"))
            raise Abort("not confirmed; nothing signed or installed")
        how = "typed"
    log_decision(cfg.decision_log, dict(record, decision="install", confirmed_by=how))
    work = crypto.expand(cfg.runtime_dir) / f"remove-{stamp}"
    work.mkdir(mode=0o700, parents=True)
    sig = sign(cfg, work, manifest)
    say("manifest.json.sig sha256:", sha256(sig))
    joined = ",".join(names)
    (work / "install_on_host.sh").write_text(
        render_installer(
            cfg,
            joined,
            joined,
            sha256(manifest),
            sha256(sig),
            mode="remove",
            reference=cfg.reference_payload,
        )
    )
    os.chmod(work / "install_on_host.sh", 0o600)
    results = install(
        cfg,
        work,
        work.name,
        ["manifest.json", "manifest.json.sig", "install_on_host.sh"],
    )
    for host, result in results.items():
        say(f"{host}: {result}")
    log_decision(cfg.decision_log, dict(record, decision="installed", results=results))
    if any(r == "FAIL" for r in results.values()):
        return 1
    say(
        "Next: delete the ciphertext files and loader lines for these names in a dotfiles PR."
    )
    return 0


# EOF
