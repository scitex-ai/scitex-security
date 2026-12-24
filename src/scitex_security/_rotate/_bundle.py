#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/_rotate/_bundle.py

"""The signed bundle of one manifest change, and which host holds which manifest.

A bundle is a private directory with ``manifest.json``, its signature, the
new ciphertext (none for a removal), the per-host installer and
``bundle.json`` (names and hashes only), which lets a kept bundle be sent
again without signing anything new. Stdlib only: the isolated rotation
worker imports this module.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Tuple

from ._common import Abort, say, sha256
from ._crypto import expand, signed_by_issuer
from ._install import _exec, render_installer, shell_path
from ._settings import RotateSettings

BUNDLE_FILE = "bundle.json"
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_NO_TRUST = "SCITEX_NO_TRUST_DIR"

#: What a host holds, compared with one bundle.
NEW = "the new manifest"
PREVIOUS = "the previous manifest"
MIXED = "the previous manifest with another signature than here"
TORN = "the new manifest without its signature"
NEWER = "a later manifest (it had this one)"
OTHER = "another manifest"
ABSENT = "no trust directory"
UNKNOWN = "unknown (no answer)"


@dataclass(frozen=True)
class Bundle:
    """Description of one signed manifest change (``bundle.json``)."""

    mode: str
    name: str
    old_name: str
    reference: str
    base_sha256: str
    base_signature_sha256: str
    manifest_sha256: str
    signature_sha256: str

    @property
    def files(self) -> List[str]:
        """Files each host needs."""
        payload = [] if self.mode == "remove" else [self.name]
        return ["manifest.json", "manifest.json.sig", *payload, "install_on_host.sh"]


def _write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    os.chmod(path, 0o600)


def write_installer(cfg: RotateSettings, work: Path, bundle: Bundle) -> None:
    """Render the per-host installer of ``bundle`` into its directory."""
    script = render_installer(
        cfg,
        bundle.name,
        bundle.old_name,
        bundle.manifest_sha256,
        bundle.signature_sha256,
        mode=bundle.mode,
        reference=bundle.reference,
    )
    _write_private(work / "install_on_host.sh", script.encode())


def write_bundle(
    cfg: RotateSettings,
    work: Path,
    *,
    mode: str,
    name: str,
    old_name: str,
    reference: str,
    base: bytes,
    manifest: bytes,
    sig: bytes,
) -> Bundle:
    """Complete ``work`` (signed manifest and ciphertext are there) as a bundle.

    ``base`` is the manifest installed here, whose signature is installed beside it.
    """
    base_sig = (expand(cfg.trust_dir) / "manifest.json.sig").read_bytes()
    bundle = Bundle(
        mode=mode,
        name=name,
        old_name=old_name,
        reference=reference,
        base_sha256=sha256(base),
        base_signature_sha256=sha256(base_sig),
        manifest_sha256=sha256(manifest),
        signature_sha256=sha256(sig),
    )
    write_installer(cfg, work, bundle)
    described = json.dumps(asdict(bundle), indent=2) + "\n"
    _write_private(work / BUNDLE_FILE, described.encode())
    return bundle


def _read_member(folder: int, name: str) -> bytes:
    """Bytes of the regular file ``name`` in the open directory ``folder``."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if stat.S_ISREG(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode):
        with os.fdopen(os.open(name, flags, dir_fd=folder), "rb") as stream:
            return stream.read()
    raise Abort(f"{name} in the bundle is not a regular file")


def copy_bundle(source: Path, private: Path) -> None:
    """Copy the kept bundle ``source`` into the empty 0700 directory ``private``.

    ``source`` is opened once and only read; it must belong to this user and
    not be writable by others. Everything after this (the checks, the
    installer script, the transfer) uses the copy.
    """
    try:
        folder = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(folder)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise Abort(f"{source} is not yours, or is writable by others")
            described = _read_member(folder, BUNDLE_FILE)
            doc = json.loads(described)
            names = ["manifest.json", "manifest.json.sig"]
            if doc["mode"] != "remove":
                names.append(doc["name"])
            if any(Path(name).name != name for name in names):
                raise ValueError("not a plain file name")
            _write_private(private / BUNDLE_FILE, described)
            for name in names:
                _write_private(private / name, _read_member(folder, name))
        finally:
            os.close(folder)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise Abort(f"{source} is not a kept bundle ({type(exc).__name__})") from None


def read_bundle(cfg: RotateSettings, work: Path) -> Bundle:
    """The bundle in ``work``, only if its files are the ones the pinned issuer signed."""
    try:
        bundle = Bundle(**json.loads((work / BUNDLE_FILE).read_text()))
        manifest = (work / "manifest.json").read_bytes()
        sig = (work / "manifest.json.sig").read_bytes()
        payloads = json.loads(manifest)["payloads"]
        cipher = None
        if bundle.mode != "remove":
            if Path(bundle.name).name != bundle.name:
                raise ValueError(bundle.name)
            cipher = sha256((work / bundle.name).read_bytes())
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise Abort(f"not a kept bundle ({type(exc).__name__})") from None
    if not _SHA_RE.fullmatch(str(bundle.base_sha256)) or (
        bundle.manifest_sha256,
        bundle.signature_sha256,
    ) != (sha256(manifest), sha256(sig)):
        raise Abort("the bundle's files do not match its bundle.json")
    if not signed_by_issuer(cfg, manifest, work / "manifest.json.sig"):
        raise Abort("the bundle is not signed by the pinned issuer")
    if cipher and cipher != (payloads.get(bundle.name) or {}).get("ciphertext_sha256"):
        raise Abort("the bundle's ciphertext is not the one its manifest approves")
    if not _reference_fits(cfg, bundle, payloads):
        raise Abort(
            f"the bundle's reference payload {bundle.reference} is not the configured one"
        )
    return bundle


def _reference_fits(cfg: RotateSettings, bundle: Bundle, payloads: Mapping) -> bool:
    """Whether ``reference`` is the configured payload or, for a rotation, the rotated one.

    A rotated payload's new entry is the old one's with another hash.
    """
    if bundle.mode != "add":
        return bundle.reference == cfg.reference_payload

    def entry(name):
        found = payloads.get(name) or {}
        return {k: v for k, v in found.items() if k != "ciphertext_sha256"}

    return (
        bundle.reference in payloads
        and bundle.reference != bundle.name
        and entry(bundle.reference) == entry(bundle.name)
    )


def _state_probe(cfg: RotateSettings) -> str:
    """Shell command: hashes of the installed manifest, its signature and the history."""
    trust = shell_path(cfg.trust_dir)
    return (
        f"[ -d {trust} ] || {{ echo {_NO_TRUST}; exit 0; }}; "
        f"cd {trust} && sha256sum manifest.json manifest.json.sig; "
        f"sha256sum history/*/manifest.json 2>/dev/null; true"
    )


def _state(bundle: Bundle, output: str) -> Tuple[str, str]:
    """``(what the host holds, first hex digits of its manifest)`` from the probe output."""
    if output.strip() == _NO_TRUST:
        return ABSENT, "-"
    found: Dict[str, str] = {}
    history = set()
    for line in output.splitlines():
        digest, _, path = line.partition("  ")
        if path.startswith("history/"):
            history.add(digest)
        elif path:
            found[path] = digest
    manifest = found.get("manifest.json")
    if not manifest:
        return UNKNOWN, "-"
    if manifest == bundle.manifest_sha256:
        whole = found.get("manifest.json.sig") == bundle.signature_sha256
        state = NEW if whole else TORN
    elif bundle.manifest_sha256 in history:
        state = NEWER
    elif manifest == bundle.base_sha256:
        whole = found.get("manifest.json.sig") == bundle.base_signature_sha256
        state = PREVIOUS if whole else MIXED
    else:
        state = OTHER
    return state, manifest[:12]


def host_states(cfg: RotateSettings, bundle: Bundle) -> Dict[str, Tuple[str, str]]:
    """Ask every configured host which manifest it holds; changes nothing."""
    states = {}
    for host in cfg.hosts:
        try:
            proc = _exec(cfg, host, _state_probe(cfg))
            states[host] = _state(bundle, proc.stdout.decode(errors="replace"))
        except (OSError, subprocess.TimeoutExpired):
            states[host] = (UNKNOWN, "-")
    return states


def finish_command(work: Path) -> str:
    """The command that sends the kept bundle to the hosts that miss it."""
    return f"scitex-security credentials install-bundle {shlex.quote(str(work))}"


def report_unfinished(
    cfg: RotateSettings, work: Path, bundle: Bundle, results: Mapping[str, str]
) -> None:
    """After a failure: which host has which manifest, and exactly how to finish."""
    say("NOT FINISHED. What each host has now:")
    for host, (state, digest) in host_states(cfg, bundle).items():
        result = results.get(host, "")
        note = f" [{result}]" if result.startswith("SKIPPED") else ""
        say(f"  {host}: {state} ({digest}){note}")
    say("The signed bundle is kept in", work)
    say(
        "To finish: repair the host that failed, then run here (with the same --config):"
    )
    say(" ", finish_command(work))


# EOF
