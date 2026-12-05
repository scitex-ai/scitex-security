#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_model.py

"""Data model of just-in-time secret grants: settings, grants, the audit log.

A *restricted* secret is encrypted only to the grant keeper's key (never to
the host keys every agent can use). An agent asks for it with a reason and a
duration; the operator approves through an approval channel; the keeper then
releases it to that one caller until the grant expires. Every step is
appended to an audit log.

Nothing here decrypts or talks to anyone: this module is state on disk.

State directory (0700; files 0600)
    ``grants/<id>.json``  one grant each, replaced atomically
    ``audit.jsonl``       append-only, each record chained to the previous
                          one by its SHA-256 (``prev``)
    ``.lock``             ``flock`` held for every state change

Where things are (highest precedence first)
    state    ``$SCITEX_SECURITY_GRANTS_DIR``, ``secret_grants.dir``,
             ``<root>/grants``
    store    ``$SCITEX_SECURITY_RESTRICTED_STORE``, ``secret_grants.store``,
             ``<root>/restricted/store``
    keys     ``$SCITEX_SECURITY_RESTRICTED_RECIPIENTS``,
             ``secret_grants.recipients``, ``<root>/restricted/recipients``
    socket   ``$SCITEX_SECURITY_GRANTS_SOCKET``, ``secret_grants.socket``
    relay    ``$SCITEX_SECURITY_GRANTS_RELAY``, ``secret_grants.relay`` (a command
             reaching a keeper elsewhere; neither set: the caller is its own keeper)

``<root>`` is ``$SCITEX_SECURITY_HOME``, else ``$SCITEX_DIR/security``, else
``~/.scitex/security``.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import fnmatch
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets as _secrets
import shlex
import socket
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator, List, Mapping, Optional, Sequence

from ._common import SecretError

ENV_DIR = "SCITEX_SECURITY_GRANTS_DIR"
ENV_STORE = "SCITEX_SECURITY_RESTRICTED_STORE"
ENV_RECIPIENTS = "SCITEX_SECURITY_RESTRICTED_RECIPIENTS"
ENV_SOCKET = "SCITEX_SECURITY_GRANTS_SOCKET"
ENV_RELAY = "SCITEX_SECURITY_GRANTS_RELAY"
#: Who is asking. The first one set wins; ``--agent`` overrides both.
ENV_AGENT = ("SCITEX_SECURITY_AGENT_ID", "SCITEX_CARDS_AGENT_ID")
CONFIG_SECTION = "secret_grants"

PENDING, APPROVED, DENIED = "pending", "approved", "denied"
EXPIRED, REVOKED, FAILED = "expired", "revoked", "failed"
LIVE_STATES = (PENDING, APPROVED)

#: No ``I L O U 0 1``: the code is read on a phone and typed back.
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
CODE_LENGTH = 8
#: Wrong codes in verified replies before the grant is closed.
MAX_BAD_CODES = 3
#: A grant never outlives this, whatever the config says.
HARD_MAX_TTL_S = 24 * 3600
REASON_MIN, REASON_MAX = 10, 160

_TTL_RE = re.compile(r"(\d{1,6})([smh])")
_AGENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}")
_UNITS = {"s": 1, "m": 60, "h": 3600}


def parse_ttl(text: "str | int | float") -> int:
    """``30m`` / ``2h`` / ``90s`` (or a number of seconds) as seconds."""
    if isinstance(text, (int, float)) and not isinstance(text, bool):
        seconds = int(text)
    else:
        m = _TTL_RE.fullmatch(str(text).strip().lower())
        if not m:
            raise SecretError(f"bad duration '{text}': use e.g. 90s, 30m or 2h", code=2)
        seconds = int(m.group(1)) * _UNITS[m.group(2)]
    if seconds < 1:
        raise SecretError(f"bad duration '{text}': must be at least 1s", code=2)
    return seconds


def format_ttl(seconds: float) -> str:
    seconds = max(0, int(seconds))
    for unit, size in (("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def new_code() -> str:
    return "".join(_secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


def show_code(code: str) -> str:
    """``K7Q2M9XD`` as ``K7Q2-M9XD``."""
    return f"{code[:4]}-{code[4:]}"


def normalize_code(text: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", text.upper())


def hash_code(grant_id: str, code: str) -> str:
    return hashlib.sha256(f"{grant_id}:{normalize_code(code)}".encode()).hexdigest()


def clean_reason(reason: str) -> str:
    """One printable line: the operator reads it next to the question, so it
    must not be able to add lines to the message or hide what is asked."""
    text = " ".join(str(reason).split())
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise SecretError("the reason contains control characters", code=2)
    if not REASON_MIN <= len(text) <= REASON_MAX:
        raise SecretError(
            f"the reason must be {REASON_MIN}-{REASON_MAX} characters "
            f"(got {len(text)}): say what the secret is needed for",
            code=2,
        )
    return text


def check_agent(agent: Optional[str]) -> str:
    if not agent or not _AGENT_RE.fullmatch(agent):
        raise SecretError(
            "no usable agent identity: pass --agent NAME or set "
            f"${ENV_AGENT[0]} (letters, digits and . _ @ : -)",
            code=2,
        )
    return agent


def secret_name(name: str) -> str:
    """The store filename for ``name`` (``NAME`` or ``NAME.gpg``).

    Letters, digits and ``. _ @ + -`` only, starting with a letter or digit:
    the name is a filename in the keeper's store AND a word in the question
    the operator reads, so it must not be able to leave the store or add
    lines to that question.
    """
    stem = name[:-4] if name.endswith(".gpg") else name
    if not _NAME_RE.fullmatch(stem) or ".." in stem:
        raise SecretError(
            f"bad name {name!r}: use a bare name like 'service' "
            "(letters, digits and . _ @ + -; at most 64 characters)"
        )
    return stem + ".gpg"


# ------------------------------------------------------------------ settings
def security_root(environ: Optional[Mapping[str, str]] = None) -> Path:
    env = os.environ if environ is None else environ
    if env.get("SCITEX_SECURITY_HOME"):
        return Path(env["SCITEX_SECURITY_HOME"]).expanduser()
    root = env.get("SCITEX_DIR") or str(
        Path(env.get("HOME") or Path.home()) / ".scitex"
    )
    return Path(root).expanduser() / "security"


def _globs(value: Any) -> tuple:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    return tuple(str(v) for v in value)


@dataclass(frozen=True)
class GrantSettings:
    """Where grants live and what may be asked for.

    ``allow`` is empty by default, so nothing can be requested until a name
    pattern is listed (deny by default); ``deny`` wins over ``allow``.
    """

    dir: Path
    store: Path
    recipients: Path
    socket: Optional[Path] = None
    allow: tuple = ()
    deny: tuple = ()
    default_ttl_s: int = 30 * 60
    max_ttl_s: int = 3600
    approval_window_s: int = 30 * 60
    max_pending: int = 3
    max_requests_per_hour: int = 5
    poll_interval_s: int = 20
    channel: str = ""
    channel_options: dict = field(default_factory=dict)
    factors: tuple = ("code", "totp")  # what an answer must prove
    totp_max_age_s: int = 300
    relay: tuple = ()  # command that reaches a keeper on another host

    @classmethod
    def load(
        cls,
        config: Optional[Mapping[str, Any]] = None,
        environ: Optional[Mapping[str, str]] = None,
    ) -> "GrantSettings":
        env = os.environ if environ is None else environ
        if config is None:
            from .._config import load_config

            config = load_config(environ=env)
        from .._config import config_section

        sec = config_section(config, CONFIG_SECTION)
        root = security_root(env)

        def place(env_name: str, key: str, default: Path) -> Path:
            raw = env.get(env_name) or sec.get(key)
            return Path(str(raw)).expanduser() if raw else default

        def count(key: str, default: int) -> int:
            try:
                return int(sec.get(key, default))
            except (TypeError, ValueError):
                raise SecretError(
                    f"{CONFIG_SECTION}.{key} must be a whole number"
                ) from None

        relay = env.get(ENV_RELAY) or sec.get("relay") or ()
        sock = env.get(ENV_SOCKET) or sec.get("socket")
        options = sec.get("channel_options") or {}
        if not isinstance(options, dict):
            raise SecretError(f"{CONFIG_SECTION}.channel_options is not a mapping")
        return cls(
            dir=place(ENV_DIR, "dir", root / "grants"),
            store=place(ENV_STORE, "store", root / "restricted" / "store"),
            recipients=place(
                ENV_RECIPIENTS, "recipients", root / "restricted" / "recipients"
            ),
            socket=Path(str(sock)).expanduser() if sock else None,
            allow=_globs(sec.get("allow")),
            deny=_globs(sec.get("deny")),
            default_ttl_s=parse_ttl(sec.get("default_ttl", "30m")),
            max_ttl_s=min(parse_ttl(sec.get("max_ttl", "1h")), HARD_MAX_TTL_S),
            approval_window_s=parse_ttl(sec.get("approval_window", "30m")),
            max_pending=count("max_pending", 3),
            max_requests_per_hour=count("max_requests_per_hour", 5),
            poll_interval_s=count("poll_interval", 20),
            channel=str(sec.get("channel") or ""),
            channel_options=dict(options),
            factors=_globs(sec.get("factors", ("code", "totp"))),
            totp_max_age_s=parse_ttl(sec.get("totp_max_age", "5m")),
            relay=tuple(shlex.split(relay))
            if isinstance(relay, str)
            else _globs(relay),
        )

    def requestable(self, name: str) -> bool:
        stem = name[:-4] if name.endswith(".gpg") else name
        if any(fnmatch.fnmatchcase(stem, g) for g in self.deny):
            return False
        return any(fnmatch.fnmatchcase(stem, g) for g in self.allow)


# -------------------------------------------------------------------- caller
@dataclass(frozen=True)
class Caller:
    """Who is asking. ``uid`` and ``pid`` come from the kernel when a keeper
    serves the request; ``agent`` is the caller's own claim within that uid."""

    agent: str
    uid: int
    pid: int
    host: str = ""

    @classmethod
    def from_process(
        cls, agent: Optional[str] = None, environ: Optional[Mapping[str, str]] = None
    ) -> "Caller":
        env = os.environ if environ is None else environ
        if not agent:
            agent = next((env[k] for k in ENV_AGENT if env.get(k)), None)
        if not agent:
            # A person at a shell (revoking, looking) is named by login.
            try:
                agent = pwd.getpwuid(os.getuid()).pw_name
            except KeyError:
                agent = None
        return cls(check_agent(agent), os.getuid(), os.getpid(), socket.gethostname())


# --------------------------------------------------------------------- grant
@dataclass
class Grant:
    id: str
    name: str
    agent: str
    uid: int
    pid: int
    host: str
    reason: str
    ttl_s: int
    state: str
    code_hash: str
    event_id: str
    created_at: float
    ask_deadline: float
    approved_at: Optional[float] = None
    expires_at: Optional[float] = None
    closed_at: Optional[float] = None
    close_reason: str = ""
    bad_codes: int = 0
    seen_replies: List[str] = field(default_factory=list)
    reads: int = 0

    def belongs_to(self, caller: Caller) -> bool:
        return self.uid == caller.uid and self.agent == caller.agent

    def code_matches(self, code: str) -> bool:
        return hmac.compare_digest(self.code_hash, hash_code(self.id, code))

    def public(self, now: float) -> dict:
        """What ``grant-status`` shows: never the code or its hash."""
        left = None
        if self.state == APPROVED and self.expires_at is not None:
            left = max(0, int(self.expires_at - now))
        elif self.state == PENDING:
            left = max(0, int(self.ask_deadline - now))
        return {
            "id": self.id,
            "name": self.name,
            "agent": self.agent,
            "uid": self.uid,
            "host": self.host,
            "state": self.state,
            "reason": self.reason,
            "ttl": format_ttl(self.ttl_s),
            "requested_at": iso(self.created_at),
            "approved_at": iso(self.approved_at),
            "expires_at": iso(self.expires_at),
            "seconds_left": left,
            "close_reason": self.close_reason,
            "reads": self.reads,
        }


def iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_grant_id(now: float) -> str:
    stamp = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"g-{stamp}-{_secrets.token_hex(4)}"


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
                json.dump(asdict(grant), fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.grants_dir / f"{grant.id}.json")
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
