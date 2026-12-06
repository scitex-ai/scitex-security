#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_approve.py

"""Approve an already-encrypted payload: sign a hash-replace manifest and install it.

For a credential whose new value is already encrypted to the fleet (for
example a mailbox password changed at the provider and re-encrypted on
one host): no value is typed. Before anything is signed:

* the ciphertext's SHA-256 must equal the operator's pinned ``--sha256``;
* its recipient key ids must equal the reference payload's (the fleet set);
* it must decrypt on this host to one non-empty line (plaintext discarded);
* the entry must exist with a kind in ``approvable_kinds`` (never
  ``shell_config``: shell payloads change through ``rotate``);
* the candidate differs from the installed manifest in exactly that
  entry's hash plus a new ``generation`` (the rule every host re-checks).

Then a typed ``install`` (or ``--yes``, logged as such) signs it with the
pinned issuer and installs it on every configured host; each host rolls
back if the reference payload stops verifying. Every decision is
appended to a 0600 log with names and hashes only.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
from pathlib import Path
from typing import Callable, Mapping, Optional

from .._rotate import _crypto as crypto
from .._rotate._common import Abort, run, say, sha256
from .._rotate._install import install_all, render_installer
from .._rotate._settings import RotateSettings

CONFIRM_WORD = "install"
_SHA_RE = re.compile(r"[0-9a-f]{64}")


def manifest_replace_hash(
    installed: Mapping,
    name: str,
    cipher_sha256: str,
    generation: str,
    kinds=("email_value",),
) -> bytes:
    """Candidate manifest: ``name``'s hash replaced and ``generation`` bumped."""
    doc = json.loads(json.dumps(installed))
    entry = (doc.get("payloads") or {}).get(name)
    if not entry:
        raise Abort(f"{name}: not in the installed manifest")
    if entry.get("kind") not in kinds or entry.get("kind") == "shell_config":
        raise Abort(f"{name}: kind {entry.get('kind')!r} is not approvable")
    if entry.get("ciphertext_sha256") == cipher_sha256:
        raise Abort(f"{name}: this ciphertext is already approved")
    if not generation or generation == doc.get("generation"):
        raise Abort("the generation must change")
    entry["ciphertext_sha256"] = cipher_sha256
    doc["generation"] = generation
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def manifest_delta_is_replace(
    installed: Mapping, candidate: Mapping, name: str
) -> bool:
    """True iff only ``name``'s ``ciphertext_sha256`` and the ``generation`` changed."""
    pa = installed.get("payloads") or {}
    pb = candidate.get("payloads") or {}
    if set(pa) != set(pb) or name not in pa:
        return False
    changed = sorted(k for k in pa if pa[k] != pb[k])

    def strip(entry):
        return {k: v for k, v in entry.items() if k != "ciphertext_sha256"}

    def others(doc):
        return {k: v for k, v in doc.items() if k not in ("payloads", "generation")}

    return (
        changed == [name]
        and strip(pa[name]) == strip(pb[name])
        and others(installed) == others(candidate)
        and bool(candidate.get("generation"))
        and installed.get("generation") != candidate.get("generation")
    )


def decrypts_cleanly(cipher: bytes, gnupghome: "str | os.PathLike[str]") -> bool:
    """gpg reports DECRYPTION_OKAY and the value is one non-empty line. Plaintext is dropped."""
    proc = run(
        [
            "gpg",
            "--no-options",
            "--homedir",
            str(gnupghome),
            "--batch",
            "--quiet",
            "--no-auto-key-retrieve",
            "--status-fd",
            "2",
            "--decrypt",
        ],
        data=cipher,
        check=False,
    )
    value = proc.stdout.rstrip(b"\r\n")
    ok = (
        proc.returncode == 0
        and b"DECRYPTION_OKAY" in proc.stderr
        and bool(value)
        and b"\0" not in value
        and b"\n" not in value
    )
    del proc, value
    return ok


def check_ciphertext(
    name: str,
    cipher: bytes,
    expected_sha256: str,
    reference_cipher: bytes,
    gnupghome: "str | os.PathLike[str]",
) -> None:
    """Every pre-signing check on the ciphertext; raises :class:`Abort` on the first failure."""
    got = sha256(cipher)
    if not _SHA_RE.fullmatch(expected_sha256 or ""):
        raise Abort("--sha256 must be 64 lowercase hex characters")
    if got != expected_sha256:
        raise Abort(f"ciphertext sha256 {got[:16]} does not match the pinned value")
    ours, fleet = crypto.keyids(cipher), crypto.keyids(reference_cipher)
    if not ours or ours != fleet:
        raise Abort("recipient key set differs from the reference payload")
    if not decrypts_cleanly(cipher, gnupghome):
        raise Abort(f"{name}: does not decrypt cleanly on this host")
    say(
        "ciphertext:",
        name,
        got,
        "| recipients: same as reference",
        f"({len(ours)} key ids) | decrypt: ok",
    )


def log_decision(path: "str | os.PathLike[str]", record: Mapping) -> None:
    """Append one JSON line to a 0600 log in a 0700 directory (no values, symlinks refused)."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(dict(record), sort_keys=True) + "\n")
    os.chmod(path, 0o600)


def approve_ciphertext(
    cfg: RotateSettings,
    name: str,
    ciphertext_path: "str | os.PathLike[str]",
    expected_sha256: str,
    *,
    dry_run: bool = False,
    yes: bool = False,
    confirm: Optional[Callable[[str], str]] = None,
    gnupghome: "str | None" = None,
    sign: Callable = crypto.sign,
    install: Callable = install_all,
    now: Optional[_dt.datetime] = None,
) -> int:
    """Approve ``ciphertext_path`` as the new ``name`` fleet-wide. Returns an exit status."""
    if not cfg.reference_payload:
        raise Abort("rotate_credential.reference_payload is required for approve")
    if name == cfg.reference_payload:
        raise Abort("the reference payload cannot approve itself")
    cipher = Path(ciphertext_path).read_bytes()
    reference = (crypto.expand(cfg.payload_dir) / cfg.reference_payload).read_bytes()
    home = gnupghome or os.environ.get("GNUPGHOME", str(Path.home() / ".gnupg"))
    check_ciphertext(name, cipher, expected_sha256, reference, home)
    installed = crypto.installed_manifest(cfg)
    stamp = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    # Full UTC second, not just the day: a same-day re-approval (e.g. a typo
    # in the first value) must still produce a new generation.
    generation = f"{stamp}-{name.split('@')[0].split('.')[0]}-approve"
    manifest = manifest_replace_hash(
        installed, name, sha256(cipher), generation, tuple(cfg.approvable_kinds)
    )
    if not manifest_delta_is_replace(installed, json.loads(manifest), name):
        raise Abort("candidate manifest is not a single hash replacement")
    say("candidate manifest sha256:", sha256(manifest), "| generation:", generation)
    record = {
        "at": stamp,
        "mode": "approve",
        "payload": name,
        "ciphertext_sha256": sha256(cipher),
        "previous_generation": installed.get("generation"),
        "generation": generation,
        "manifest_sha256": sha256(manifest),
    }
    if dry_run:
        say("issuer key available for signing:", crypto.signer_available(cfg))
        log_decision(cfg.decision_log, dict(record, decision="dry-run"))
        say("DRY-RUN complete: nothing signed or installed")
        return 0
    if yes:
        how = "--yes"
        say("confirmed by --yes (logged)")
    else:
        answer = (confirm or input)(
            f"Type '{CONFIRM_WORD}' to sign and install fleet-wide: "
        )
        if answer.strip() != CONFIRM_WORD:
            log_decision(cfg.decision_log, dict(record, decision="declined"))
            raise Abort("not confirmed; nothing signed or installed")
        how = "typed"
    log_decision(cfg.decision_log, dict(record, decision="install", confirmed_by=how))
    work = crypto.expand(cfg.runtime_dir) / f"approve-{name.split('@')[0]}-{stamp}"
    work.mkdir(mode=0o700, parents=True)
    (work / name).write_bytes(cipher)
    os.chmod(work / name, 0o600)
    sig = sign(cfg, work, manifest)
    say("manifest.json.sig sha256:", sha256(sig))
    (work / "install_on_host.sh").write_text(
        render_installer(
            cfg,
            name,
            name,
            sha256(manifest),
            sha256(sig),
            mode="replace",
            reference=cfg.reference_payload,
        )
    )
    os.chmod(work / "install_on_host.sh", 0o600)
    files = ["manifest.json", "manifest.json.sig", name, "install_on_host.sh"]
    results = install(cfg, work, work.name, files)
    for host, result in results.items():
        say(f"{host}: {result}")
    log_decision(cfg.decision_log, dict(record, decision="installed", results=results))
    if any(r == "FAIL" for r in results.values()):
        say("Some hosts failed. Bundle kept in", work)
        return 1
    say("Next: commit the approved ciphertext to the payload repository in a PR.")
    return 0


# EOF
