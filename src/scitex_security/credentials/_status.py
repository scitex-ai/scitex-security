#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_status.py

"""Credential status: store copy vs installed manifest vs committed copy, by hash only.

For each payload the row says whether the ciphertext in the payload dir
is the one the installed, signed manifest approves (``ok``), differs
(``MISMATCH``: the verifier will refuse it) or is missing. When the
payload dir is backed by a git repository, the committed copy (``HEAD``)
is compared too. No file is decrypted and no value is read.

:func:`remote_probe` is the shell command run on other hosts over ssh; it
prints the installed manifest and ``sha256sum`` lines, nothing else.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence

_MARK = "__SCITEX_STATUS_SPLIT__"


@dataclass(frozen=True)
class StatusRow:
    host: str
    payload: str
    kind: str
    approved: str  # first 16 hex of the manifest hash
    store: str  # first 16 hex of the store copy, "-" if missing
    store_state: str  # ok | MISMATCH | missing
    committed_state: str  # ok | MISMATCH | missing | n/a

    def as_dict(self) -> dict:
        return asdict(self)


def _sha_file(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _committed_sha(path: Path) -> Optional[str]:
    """Hash of ``HEAD:<path>`` when the file lives in a git work tree, else ``None``."""
    real = path.resolve()
    try:
        top = (
            subprocess.run(
                ["git", "-C", str(real.parent), "rev-parse", "--show-toplevel"],
                capture_output=True,
                timeout=20,
                check=True,
            )
            .stdout.decode()
            .strip()
        )
        rel = real.relative_to(top)
        blob = subprocess.run(
            ["git", "-C", top, "show", f"HEAD:{rel.as_posix()}"],
            capture_output=True,
            timeout=20,
            check=True,
        ).stdout
    except (
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        ValueError,
        OSError,
    ):
        return None
    return hashlib.sha256(blob).hexdigest()


def rows_from(
    host: str,
    manifest: Mapping,
    store_hashes: Mapping[str, Optional[str]],
    committed_hashes: Optional[Mapping[str, Optional[str]]] = None,
    names: Optional[Sequence[str]] = None,
) -> List[StatusRow]:
    """Status rows from hashes alone (pure; shared by the local and remote paths)."""
    payloads = manifest.get("payloads") or {}
    wanted = list(names) if names else sorted(payloads)
    rows = []
    for name in wanted:
        entry = payloads.get(name) or {}
        approved = entry.get("ciphertext_sha256") or ""
        store = store_hashes.get(name)
        if not entry:
            state = "NOT-IN-MANIFEST"
        elif store is None:
            state = "missing"
        else:
            state = "ok" if store == approved else "MISMATCH"
        if committed_hashes is None:
            committed = "n/a"
        else:
            c = committed_hashes.get(name)
            committed = (
                "missing" if c is None else ("ok" if c == approved else "MISMATCH")
            )
        rows.append(
            StatusRow(
                host,
                name,
                str(entry.get("kind", "-")),
                approved[:16] or "-",
                (store or "-")[:16],
                state,
                committed,
            )
        )
    return rows


def local_status(
    trust_dir: str,
    payload_dir: Path,
    names: Optional[Sequence[str]] = None,
    host: str = "local",
) -> List[StatusRow]:
    manifest = json.loads((Path(trust_dir) / "manifest.json").read_text())
    selected = list(names) if names else sorted(manifest.get("payloads") or {})
    store = {n: _sha_file(payload_dir / n) for n in selected}
    committed = {n: _committed_sha(payload_dir / n) for n in selected}
    if all(v is None for v in committed.values()):
        committed = None
    return rows_from(host, manifest, store, committed, selected)


def remote_probe(trust_dir: str, payload_dir_shell: str, names: Sequence[str]) -> str:
    """Shell command: installed manifest, a marker, then ``sha256sum`` of the named files."""
    files = " ".join(f"{payload_dir_shell}/{shlex.quote(n)}" for n in names)
    return (
        f"cat {shlex.quote(trust_dir)}/manifest.json; echo; echo {_MARK}; "
        f"sha256sum {files} 2>/dev/null; true"
    )


def parse_probe(host: str, output: str, names: Sequence[str]) -> List[StatusRow]:
    head, _, tail = output.partition(_MARK)
    manifest = json.loads(head)
    store: Dict[str, Optional[str]] = {n: None for n in names}
    for line in tail.strip().splitlines():
        digest, _, path = line.strip().partition("  ")
        name = Path(path).name
        if name in store:
            store[name] = digest
    return rows_from(host, manifest, store, None, names)


# EOF
