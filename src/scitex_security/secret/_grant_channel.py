#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_channel.py

"""Approval channels: how the operator is asked, and how the answer comes back.

A channel is a plug-in with two operations (contract version 1):

``ask(Ask)``
    Put one question in front of the operator. Raise :class:`ChannelError`
    when it could not be delivered; the grant is then closed as ``failed``.

``replies(since)``
    Return the answers that arrived after ``since`` (epoch seconds) as
    :class:`Reply` objects. The channel, not the grant keeper, decides
    ``verified``: it is True only when the channel has itself established
    that the reply comes from the operator AND answers the very question
    sent under ``event_id`` (for mail: a threaded reply matched by
    Message-ID, from the operator's address, with no authentication
    failure). Text that merely quotes a code is not verification.

The keeper only acts on verified replies, and only on their first line:
``OK <code>`` (plus whatever the configured approval factors ask for, e.g.
``OK <code> <authenticator code>``) approves, ``NO`` denies. Return replies
oldest first: where two answers carry the same authenticator code, the one
that arrived first is the one that counts.

Built in: ``mail`` (``_grant_mail``) lets the keeper send the question and
read the answers itself, from a mailbox of its own, over SMTP and IMAP; use
it when the keeper runs apart from the agents. ``command`` runs two
configured programs, so the keeper needs no mail access of its own::

    secret_grants:
      channel: command
      channel_options:
        ask:     [send-notice, --event-id, "{event_id}", --notice-file, "{notice_file}"]
        replies: [list-replies, --since-minutes, "{since_minutes}"]

``ask`` receives a scitex-notification ``notice`` (JSON, kind NEEDS-YOU,
one question) at ``{notice_file}``; ``replies`` prints one JSON object per
line: ``{"event_id", "reply_id", "verified", "text"}``. Placeholders:
``{event_id}``, ``{notice_file}``, ``{agent}`` (ask); ``{since_minutes}``,
``{since_epoch}`` (replies). A leading ``~`` in a configured word is expanded.

Any other channel is named ``package.module:factory``; the factory is called
with ``channel_options`` and returns an object with the two methods above.
"""

from __future__ import annotations

import importlib
import json
import math
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Mapping, Optional, Protocol, Sequence, runtime_checkable

from ._common import SecretError, wipe
from ._grant_model import format_ttl, show_code

CONTRACT_VERSION = 1
EVENT_PREFIX = "secret-grant:"


class ChannelError(SecretError):
    """The approval channel could not ask, or could not be read."""


@dataclass(frozen=True)
class Ask:
    """One question for the operator."""

    grant_id: str
    event_id: str
    name: str
    agent: str
    host: str
    reason: str
    ttl_s: int
    code: str
    answer_within_s: int
    #: Names of the factors the answer must satisfy (``_grant_factor``).
    factors: tuple = ("code",)
    #: What the grant permits, from the secret's use policy ('' = release).
    use: str = ""
    #: Whether an approval lets the agent receive the value itself.
    releasable: bool = True


@dataclass(frozen=True)
class Reply:
    """One answer, as the channel saw it."""

    event_id: str
    reply_id: str
    verified: bool
    text: str


@runtime_checkable
class ApprovalChannel(Protocol):
    def ask(self, ask: Ask) -> None: ...

    def replies(self, since: float) -> List[Reply]: ...


def question_text(ask: Ask, stem: str, ttl: str) -> str:
    """The first line says truthfully whether the value is released."""
    if ask.use and not ask.releasable:
        return (
            f"USE ONLY: let agent {ask.agent} use secret '{stem}' for {ttl}? "
            "The value is never released to it."
        )
    if ask.use:
        return (
            f"RELEASE secret '{stem}' to agent {ask.agent} for {ttl}? The agent "
            "receives the value (and may also use it through the keeper)."
        )
    return f"Release secret '{stem}' to agent {ask.agent} for {ttl}?"


def notice_data(ask: Ask) -> dict:
    """The question as scitex-notification ``notice`` data.

    The recommended answer is always "deny": the keeper cannot know whether
    a request is expected, and approving must be the deliberate act of
    typing the code.
    """
    stem = ask.name[:-4] if ask.name.endswith(".gpg") else ask.name
    ttl = format_ttl(ask.ttl_s)
    code = show_code(ask.code)
    if "totp" in ask.factors:
        approve = (
            f'approve: reply "OK {code} 000000" (first line; '
            "000000 = the code your authenticator app shows now)"
        )
    else:
        approve = f'approve: reply "OK {code}" (first line of your reply)'
    return {
        "kind": "NEEDS-YOU",
        "title": f"secret {stem} for {ask.agent}, {ttl}?",
        "questions": [
            {
                "text": question_text(ask, stem, ttl),
                "options": [
                    approve,
                    'deny: reply "NO", or do not answer',
                ],
                "recommend": "B",
            }
        ],
        "running": [
            *(
                [f"allowed use (set when the secret was stored): {ask.use}"]
                if ask.use
                else []
            ),
            f"reason given by the agent: {ask.reason}",
            f"asked from {ask.host}; unanswered requests lapse after "
            f"{format_ttl(ask.answer_within_s)}; approve only if you expected this",
        ],
        "meta": {"agent": ask.agent, "host": ask.host, "refs": ask.grant_id},
    }


# ------------------------------------------------------------------- command
def _argv(template: Sequence[str], values: Mapping[str, str]) -> List[str]:
    out = []
    for part in template:
        text = str(part)
        if text.startswith("~"):  # the configured text only, never a value
            text = os.path.expanduser(text)
        for key, value in values.items():
            text = text.replace("{" + key + "}", value)
        out.append(text)
    return out


def _tail(raw: bytes) -> str:
    lines = [ln for ln in raw.decode(errors="replace").splitlines() if ln.strip()]
    return lines[-1][:200] if lines else ""


class CommandChannel:
    """Ask and read replies by running two configured programs."""

    def __init__(
        self,
        ask: Sequence[str],
        replies: Sequence[str],
        timeout_s: float = 120.0,
    ):
        if not ask or not replies:
            raise ChannelError(
                "the command channel needs channel_options.ask and "
                "channel_options.replies (each a list: program, then arguments)"
            )
        self._ask = [str(a) for a in ask]
        self._replies = [str(a) for a in replies]
        self._timeout = float(timeout_s)

    def _run(self, argv: List[str], what: str) -> subprocess.CompletedProcess:
        try:
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ChannelError(
                f"approval channel: could not run the {what} command "
                f"({type(exc).__name__})"
            ) from None
        if proc.returncode != 0:
            why = _tail(proc.stderr)
            raise ChannelError(
                f"approval channel: the {what} command exited {proc.returncode}"
                + (f": {why}" if why else "")
            )
        return proc

    def ask(self, ask: Ask) -> None:
        old_umask = os.umask(0o077)
        work = Path(tempfile.mkdtemp(prefix="scitex-grant."))
        notice = work / "notice.json"
        try:
            notice.write_text(json.dumps(notice_data(ask)), encoding="utf-8")
            self._run(
                _argv(
                    self._ask,
                    {
                        "event_id": ask.event_id,
                        "notice_file": str(notice),
                        "agent": ask.agent,
                    },
                ),
                "ask",
            )
        finally:
            wipe(notice)  # it carries the one-time code
            work.rmdir()
            os.umask(old_umask)

    def replies(self, since: float) -> List[Reply]:
        import time

        minutes = max(1, math.ceil((time.time() - since) / 60.0) + 1)
        proc = self._run(
            _argv(
                self._replies,
                {"since_minutes": str(minutes), "since_epoch": str(int(since))},
            ),
            "replies",
        )
        out = []
        for line in proc.stdout.decode(errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                out.append(
                    Reply(
                        event_id=str(row["event_id"] or ""),
                        reply_id=str(row["reply_id"]),
                        # Only the JSON value true verifies; "yes", 1 or a
                        # missing field do not.
                        verified=row["verified"] is True,
                        text=str(row.get("text") or ""),
                    )
                )
            except (ValueError, KeyError, TypeError):
                # A reader we cannot parse may be hiding a denial.
                raise ChannelError(
                    "approval channel: the replies command printed a line that "
                    "is not {event_id, reply_id, verified, text} JSON"
                ) from None
        return out


def load_channel(name: str, options: Optional[Mapping] = None) -> ApprovalChannel:
    """The channel ``name`` configured with ``options``."""
    options = dict(options or {})
    if not name:
        raise ChannelError(
            "no approval channel is configured: set secret_grants.channel "
            "(e.g. 'command') in the scitex-security config"
        )
    if name == "mail":
        from ._grant_mail import MailChannel

        return MailChannel(options)
    if name == "command":
        return CommandChannel(
            options.get("ask") or (),
            options.get("replies") or (),
            float(options.get("timeout", 120.0)),
        )
    module, _, attr = name.partition(":")
    if not module or not attr:
        raise ChannelError(
            f"unknown approval channel '{name}': use 'command' or "
            "'package.module:factory'"
        )
    try:
        factory = getattr(importlib.import_module(module), attr)
    except (ImportError, AttributeError) as exc:
        raise ChannelError(f"cannot load approval channel '{name}': {exc}") from None
    channel = factory(options)
    if not isinstance(channel, ApprovalChannel):
        raise ChannelError(
            f"approval channel '{name}' has no ask(ask) / replies(since) methods"
        )
    return channel


def channel_for(settings) -> ApprovalChannel:
    """The channel of ``settings``; it also learns the state directory
    (``state_dir``), where a channel may keep what it must remember."""
    options = dict(settings.channel_options, state_dir=str(settings.dir))
    if settings.channel == "mail" and "totp" not in settings.factors:
        # Mail cannot prove who answered (see _grant_mail); no setting
        # turns this off.
        raise ChannelError(
            "the mail channel needs the 'totp' approval factor "
            "(secret_grants.factors): mail alone proves nothing"
        )
    if (
        settings.channel == "command"
        and options.get("trust_command_verified") is not True
    ):
        # The two programs decide what counts as verified.
        raise ChannelError(
            "the command channel trusts its programs to say which reply is "
            "verified: set channel_options.trust_command_verified: true to "
            "accept that, or use the mail channel"
        )
    return load_channel(settings.channel, options)


__all__ = [
    "CONTRACT_VERSION",
    "ApprovalChannel",
    "Ask",
    "ChannelError",
    "CommandChannel",
    "Reply",
    "channel_for",
    "load_channel",
    "notice_data",
]

# EOF
