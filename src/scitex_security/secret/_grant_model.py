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

import datetime as dt
import fnmatch
import hashlib
import hmac
import os
import pwd
import re
import secrets as _secrets
import shlex
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Mapping, Optional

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
#: Session-friendly defaults (operator's decision, 2026-12-22): one
#: approval covers a working session, read any number of times. A value
#: in the keeper's config wins (``scitex-security keeper configure``).
DEFAULT_TTL_S = 2 * 3600
DEFAULT_MAX_TTL_S = 8 * 3600
DEFAULT_REQUESTS_PER_HOUR = 20
#: How long a pending request waits for the operator by default. Long
#: enough for an answer from a phone; the authenticator code in that answer
#: must still be fresh when the keeper reads it (``totp_max_age``).
DEFAULT_APPROVAL_WINDOW_S = 60 * 60
#: A pending request never waits longer than this, whatever the config says.
HARD_MAX_APPROVAL_WINDOW_S = 24 * 3600
#: After the answer deadline, the keeper reads its channel once more and only
#: then closes the request. An answer sent just before the deadline (mail
#: takes seconds to minutes, the channel is read every ``poll_interval``)
#: still counts; nothing sent this much later can.
ANSWER_GRACE_S = 120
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


def _discoverable(value: Any) -> dict[str, dict[str, str]]:
    """Validate the operator-published descriptions for exact relay clients."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise SecretError(
            "secret_grants.discoverable must map relay clients to capabilities"
        )
    capabilities = {}
    for client, entries in value.items():
        if (
            not isinstance(client, str)
            or not client
            or not isinstance(entries, Mapping)
        ):
            raise SecretError(
                "each discoverable relay client must have a name and a mapping"
            )
        published = {}
        for name, description in entries.items():
            if not isinstance(name, str) or not isinstance(description, str):
                raise SecretError(
                    "discoverable capabilities need a name and a description"
                )
            if not description.strip() or not description.isprintable():
                raise SecretError(
                    "discoverable capability descriptions must be printable lines"
                )
            filename = secret_name(name)
            if filename in published:
                raise SecretError(f"duplicate discoverable capability {filename!r}")
            published[filename] = description.strip()
        capabilities[client] = published
    return capabilities


@dataclass(frozen=True)
class GrantSettings:
    """Keeper configuration. Deny patterns take precedence over allow."""

    dir: Path
    store: Path
    recipients: Path
    socket: Optional[Path] = None
    allow: tuple = ()
    deny: tuple = ()
    default_ttl_s: int = DEFAULT_TTL_S
    max_ttl_s: int = DEFAULT_MAX_TTL_S
    approval_window_s: int = DEFAULT_APPROVAL_WINDOW_S
    max_pending: int = 1  # open questions, keeper-wide
    max_pending_per_client: int = 1
    max_requests_per_hour: int = DEFAULT_REQUESTS_PER_HOUR  # per client
    max_reads: int = 0  # releases per grant; 0 = any number until it expires
    relay_users: tuple = ()  # accounts whose requests come through the relay
    admin_users: tuple = ()  # accounts that may store, retire, revoke all
    review_users: tuple = ()  # accounts restricted to browser review operations
    recipient_fingerprints: tuple = ()  # pinned keys of the restricted class
    poll_interval_s: int = 20
    channel: str = ""
    channel_options: dict = field(default_factory=dict)
    factors: tuple = ("code", "totp")  # what an answer must prove
    totp_max_age_s: int = 300
    #: Authenticator window for a code typed on the console page (no mail delay).
    review_totp_max_age_s: int = 60
    relay: tuple = ()  # command that reaches a keeper on another host
    # agent-blind use (``_grant_use``), keeper side
    upstream_ca_file: Optional[Path] = None  # trust only this CA bundle
    upstream_private_ok: tuple = ()  # CIDRs an HTTP upstream may resolve to
    http_max_request_bytes: int = 1024 * 1024
    http_max_response_bytes: int = 4 * 1024 * 1024
    http_timeout_s: int = 20
    max_concurrent_uses: int = 4  # uses running at once, keeper-wide
    discoverable: dict[str, dict[str, str]] = field(default_factory=dict)
    bound_http: dict = field(default_factory=dict)
    bound_script: dict = field(default_factory=dict)
    enforce_github_admin: bool = False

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
        ca_file = sec.get("upstream_ca_file")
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
            default_ttl_s=parse_ttl(sec.get("default_ttl", DEFAULT_TTL_S)),
            max_ttl_s=min(
                parse_ttl(sec.get("max_ttl", DEFAULT_MAX_TTL_S)), HARD_MAX_TTL_S
            ),
            approval_window_s=min(
                parse_ttl(sec.get("approval_window", "60m")),
                HARD_MAX_APPROVAL_WINDOW_S,
            ),
            max_pending=count("max_pending", 1),
            max_pending_per_client=count("max_pending_per_client", 1),
            max_requests_per_hour=count(
                "max_requests_per_hour", DEFAULT_REQUESTS_PER_HOUR
            ),
            max_reads=count("max_reads", 0),
            relay_users=_globs(sec.get("relay_users")),
            admin_users=_globs(sec.get("admin_users")),
            review_users=_globs(sec.get("review_users")),
            recipient_fingerprints=tuple(
                f.replace(" ", "").upper()
                for f in _globs(sec.get("recipient_fingerprints"))
            ),
            poll_interval_s=count("poll_interval", 20),
            channel=str(sec.get("channel") or ""),
            channel_options=dict(options),
            factors=_globs(sec.get("factors", ("code", "totp"))),
            totp_max_age_s=parse_ttl(sec.get("totp_max_age", "5m")),
            review_totp_max_age_s=parse_ttl(sec.get("review_totp_max_age", "60s")),
            relay=tuple(shlex.split(relay))
            if isinstance(relay, str)
            else _globs(relay),
            upstream_ca_file=Path(str(ca_file)).expanduser() if ca_file else None,
            upstream_private_ok=_globs(sec.get("upstream_private_ok")),
            http_max_request_bytes=count("http_max_request_bytes", 1024 * 1024),
            http_max_response_bytes=count("http_max_response_bytes", 4 * 1024 * 1024),
            http_timeout_s=parse_ttl(sec.get("http_timeout", "20s")),
            max_concurrent_uses=count("max_concurrent_uses", 4),
            discoverable=_discoverable(sec.get("discoverable")),
            bound_http=sec.get("bound_http", {}),
            bound_script=sec.get("bound_script", {}),
            enforce_github_admin=sec.get("enforce_github_admin", False),
        )

    def requestable(self, name: str) -> bool:
        stem = name[:-4] if name.endswith(".gpg") else name
        if any(fnmatch.fnmatchcase(stem, g) for g in self.deny):
            return False
        return any(fnmatch.fnmatchcase(stem, g) for g in self.allow)


# -------------------------------------------------------------------- caller
@dataclass(frozen=True)
class Caller:
    """Who is asking.

    ``uid`` and ``pid`` come from the kernel when a keeper serves the
    request. ``client`` is the name the relay was started with (fixed per
    SSH key on the keeper, never taken from the request); it is empty for a
    caller on the keeper host itself. ``agent`` is only a label the caller
    chose: it tells requests apart, it proves nothing.
    """

    agent: str
    uid: int
    pid: int
    host: str = ""
    client: str = ""
    fixed_agent: bool = False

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
    client: str = ""
    ciphertext_sha256: str = ""
    #: SHA-256 of the use policy file at request time ('' = none).
    policy_sha256: str = ""
    #: What the operator was told the grant permits (the policy, in words).
    use: str = ""
    #: Agent-blind uses made with this grant.
    uses: int = 0
    #: Serials of the SSH certificates issued under it (for a revocation list).
    serials: List[int] = field(default_factory=list)
    #: Message-ID of the question, kept when the channel binds replies by
    #: thread (``binds_replies``); a verified reply naming it is tied to
    #: this grant without the typed code ('' = typed code needed).
    question_ref: str = ""
    #: More thread references a reply may name to answer this grant: the
    #: keeper's own "could not approve" mails (``_grant_reject``).
    thread_refs: List[str] = field(default_factory=list)
    #: What happened, oldest first (``{"at", "event", "reason"}``). Kept when
    #: the grant closes, so a refusal stays visible after a revoke.
    notes: List[dict] = field(default_factory=list)
    #: When the operator was last told that his answer did not count.
    rejected_at: Optional[float] = None
    binding: Optional[dict] = None

    def note(self, now: float, event: str, reason: str = "") -> None:
        self.notes.append({"at": iso(now), "event": event, "reason": reason})
        del self.notes[:-50]

    def same_principal(self, caller: Caller) -> bool:
        """Asked through the same transport identity (relay client, or Unix
        user on the keeper host)."""
        return self.uid == caller.uid and self.client == caller.client

    def belongs_to(self, caller: Caller) -> bool:
        return self.same_principal(caller) and self.agent == caller.agent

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
            "client": self.client,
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
            "use": self.use,
            "uses": self.uses,
            "notes": list(self.notes),
            "last_refusal": next(
                (n["reason"] for n in reversed(self.notes) if n["event"] == "refused"),
                "",
            ),
        }


def iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_grant_id(now: float) -> str:
    stamp = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"g-{stamp}-{_secrets.token_hex(4)}"


from ._grant_state import GrantState, live  # noqa: E402,F401  (re-exported)

# EOF
