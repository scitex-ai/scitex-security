#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_add.py

"""Add a NEW already-encrypted payload to the signed manifest (operator-run, controller only).

``approve`` and ``put`` only change an entry that already exists. A new
consumer (for example a backup repository password that a new root launcher
releases) needs a new entry. This is the only way to create one, and it is
deliberately narrower than ``approve``:

* the ciphertext's SHA-256 must equal the operator's pinned ``--sha256``;
* its recipient key ids must equal the reference payload's (the fleet set);
* it must decrypt on this host to one non-empty line (plaintext discarded);
* the name must be a plain ``*.gpg`` file name that is not yet in the
  installed manifest; the kind is never ``shell_config`` (shell payloads
  come in through ``rotate``);
* the candidate differs from the installed manifest by exactly that one new
  entry plus a new ``generation`` -- the same rule every host re-checks
  (installer mode ``new``) before replacing its installed manifest;
* the issuer's signing key must be usable here, so it runs on the
  controller only.

There is no ``--yes``: signing and installing always needs the typed word
``install``. ``--dry-run`` checks and builds the manifest and signs nothing.
Every decision is appended to the 0600 decision log with names and hashes
only. Each host rolls back if the reference payload stops verifying.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
from pathlib import Path
from typing import Callable, Mapping, Optional

from .._rotate import _crypto as crypto
from .._rotate._common import Abort, say, sha256
from .._rotate._install import install_all, render_installer
from .._rotate._settings import RotateSettings
from ._approve import CONFIRM_WORD, check_ciphertext, log_decision

#: Kind given to a new entry unless the operator names another approvable kind.
DEFAULT_KIND = "secret_value"
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._+-]*\.gpg")


def manifest_add_entry(
    installed: Mapping, name: str, cipher_sha256: str, kind: str, generation: str
) -> bytes:
    """Candidate manifest: one new ``name`` entry and ``generation`` bumped."""
    if not _NAME_RE.fullmatch(name or "") or Path(name).name != name:
        raise Abort(f"{name!r}: not a plain payload file name (*.gpg)")
    if not kind or kind == "shell_config":
        raise Abort(f"kind {kind!r} cannot be added here (shell payloads use rotate)")
    if not re.fullmatch(r"[0-9a-f]{64}", cipher_sha256 or ""):
        raise Abort("ciphertext sha256 must be 64 lowercase hex characters")
    doc = json.loads(json.dumps(installed))
    payloads = doc.get("payloads")
    if not isinstance(payloads, dict):
        raise Abort("installed manifest has no payloads")
    if name in payloads:
        raise Abort(f"{name}: already in the installed manifest (use approve)")
    if not generation or generation == doc.get("generation"):
        raise Abort("the generation must change")
    payloads[name] = {"ciphertext_sha256": cipher_sha256, "kind": kind}
    doc["generation"] = generation
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def manifest_delta_is_new(installed: Mapping, candidate: Mapping, name: str) -> bool:
    """True iff ``candidate`` = ``installed`` + the one ``name`` entry + a new generation.

    Mirrors installer mode ``new`` (each host's check before it installs).
    """
    pa = installed.get("payloads") or {}
    pb = candidate.get("payloads") or {}
    added, removed = set(pb) - set(pa), set(pa) - set(pb)
    changed = [k for k in set(pa) & set(pb) if pa[k] != pb[k]]

    def others(doc):
        return {k: v for k, v in doc.items() if k not in ("payloads", "generation")}

    return (
        added == {name}
        and not removed
        and not changed
        and pb[name].get("kind") not in (None, "shell_config")
        and others(installed) == others(candidate)
        and bool(candidate.get("generation"))
        and installed.get("generation") != candidate.get("generation")
    )


def add_ciphertext(
    cfg: RotateSettings,
    name: str,
    ciphertext_path: "str | os.PathLike[str]",
    expected_sha256: str,
    *,
    kind: str = DEFAULT_KIND,
    dry_run: bool = False,
    confirm: Optional[Callable[[str], str]] = None,
    gnupghome: "str | None" = None,
    signer_available: Callable = crypto.signer_available,
    sign: Callable = crypto.sign,
    install: Callable = install_all,
    now: Optional[_dt.datetime] = None,
) -> int:
    """Add ``ciphertext_path`` as the new payload ``name`` fleet-wide. Returns an exit status."""
    if not cfg.reference_payload:
        raise Abort("rotate_credential.reference_payload is required for add")
    if name == cfg.reference_payload:
        raise Abort("the reference payload is already approved")
    if kind not in set(cfg.approvable_kinds) | {DEFAULT_KIND}:
        raise Abort(
            f"kind {kind!r} is not approvable "
            f"(allowed: {sorted(set(cfg.approvable_kinds) | {DEFAULT_KIND})})"
        )
    cipher = Path(ciphertext_path).read_bytes()
    reference = (crypto.expand(cfg.payload_dir) / cfg.reference_payload).read_bytes()
    home = gnupghome or os.environ.get("GNUPGHOME", str(Path.home() / ".gnupg"))
    check_ciphertext(name, cipher, expected_sha256, reference, home)
    installed = crypto.installed_manifest(cfg)
    stamp = (now or _dt.datetime.now(_dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    generation = f"{stamp[:8]}-{name.split('@')[0].split('.')[0]}-add"
    manifest = manifest_add_entry(installed, name, sha256(cipher), kind, generation)
    if not manifest_delta_is_new(installed, json.loads(manifest), name):
        raise Abort("candidate manifest is not a single new entry")
    say(
        "candidate manifest sha256:",
        sha256(manifest),
        "| generation:",
        generation,
        "| adding:",
        name,
        f"(kind {kind})",
    )
    record = {
        "at": stamp,
        "mode": "add",
        "payload": name,
        "kind": kind,
        "ciphertext_sha256": sha256(cipher),
        "previous_generation": installed.get("generation"),
        "generation": generation,
        "manifest_sha256": sha256(manifest),
    }
    can_sign = signer_available(cfg)
    if dry_run:
        say("issuer key available for signing:", can_sign)
        log_decision(cfg.decision_log, dict(record, decision="dry-run"))
        say("DRY-RUN complete: nothing signed or installed")
        return 0
    if not can_sign:
        log_decision(cfg.decision_log, dict(record, decision="refused-no-signer"))
        raise Abort(
            "the issuer signing key is not usable here; run add on the controller"
        )
    answer = (confirm or input)(
        f"Type '{CONFIRM_WORD}' to add {name} and install fleet-wide: "
    )
    if answer.strip() != CONFIRM_WORD:
        log_decision(cfg.decision_log, dict(record, decision="declined"))
        raise Abort("not confirmed; nothing signed or installed")
    log_decision(
        cfg.decision_log, dict(record, decision="install", confirmed_by="typed")
    )
    work = crypto.expand(cfg.runtime_dir) / f"add-{name.split('@')[0]}-{stamp}"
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
            mode="new",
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
    say("Next: commit the added ciphertext to the payload repository in a PR.")
    return 0


# EOF
