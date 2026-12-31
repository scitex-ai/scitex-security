#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_state.py

"""Grants and the audit log on disk (see ``_grant_model`` for the layout)."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterator, List, Optional, Sequence

from ._common import SecretError
from ._grant_model import LIVE_STATES, Caller, Grant, iso


# --------------------------------------------------------------------- state
class GrantState:
    """The grants and the audit log under one state directory."""

    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.grants_dir = self.dir / "grants"
        self.audit_path = self.dir / "audit.jsonl"

    def prepare(self) -> None:
        for d in (self.dir, self.grants_dir):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(d, 0o700)

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        self.prepare()
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def save(self, grant: Grant) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".grant.", dir=str(self.grants_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                record = asdict(grant)
                if grant.binding is None:
                    record.pop("binding")
                json.dump(record, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.grants_dir / f"{grant.id}.json")
            if grant.binding:
                directory = os.open(self.grants_dir, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def load_all(self) -> List[Grant]:
        if not self.grants_dir.is_dir():
            return []
        out = []
        for path in sorted(self.grants_dir.glob("g-*.json")):
            try:
                out.append(Grant(**json.loads(path.read_text(encoding="utf-8"))))
            except (ValueError, TypeError) as exc:
                # A grant that cannot be read grants nothing; say so loudly
                # rather than skip it, so a damaged state is not mistaken
                # for an empty one.
                raise SecretError(f"unreadable grant file {path}: {exc}") from None
        out.sort(key=lambda g: (g.created_at, g.id))
        return out

    # audit ----------------------------------------------------------------
    def _last_line(self) -> bytes:
        try:
            with open(self.audit_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 65536))
                lines = fh.read().splitlines()
        except FileNotFoundError:
            return b""
        return lines[-1] if lines else b""

    def audit(
        self,
        event: str,
        now: float,
        *,
        grant: Optional[Grant] = None,
        caller: Optional[Caller] = None,
        **detail: Any,
    ) -> dict:
        """Append one record. Call with the state lock held."""
        record: dict = {"ts": iso(now), "event": event}
        if grant is not None:
            record.update(grant=grant.id, name=grant.name, agent=grant.agent)
        if caller is not None:
            record.update(
                by_agent=caller.agent,
                by_uid=caller.uid,
                by_pid=caller.pid,
                by_host=caller.host,
            )
        record.update({k: v for k, v in detail.items() if v is not None})
        record["prev"] = hashlib.sha256(self._last_line()).hexdigest()
        line = json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n"
        fd = os.open(self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        return record

    def read_audit(self) -> List[dict]:
        try:
            raw = self.audit_path.read_bytes()
        except FileNotFoundError:
            return []
        return [json.loads(line) for line in raw.splitlines() if line.strip()]

    def verify_audit(self) -> int:
        """Check the chain; return the number of records.

        Raises
        ------
        SecretError
            At the first record that does not name its predecessor's hash
            (a line was edited, removed or inserted).
        """
        try:
            lines = self.audit_path.read_bytes().splitlines()
        except FileNotFoundError:
            return 0
        prev = b""
        for i, line in enumerate(lines, 1):
            want = hashlib.sha256(prev).hexdigest()
            try:
                got = json.loads(line).get("prev")
            except ValueError:
                got = None
            if got != want:
                raise SecretError(
                    f"audit log {self.audit_path} is broken at record {i}"
                )
            prev = line
        return len(lines)


def live(grants: Sequence[Grant]) -> List[Grant]:
    return [g for g in grants if g.state in LIVE_STATES]


# EOF
