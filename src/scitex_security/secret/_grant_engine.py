#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_engine.py

"""The grant keeper: request, approve, release, expire, revoke -- all audited.

Life of a grant::

    request ──ask──> pending ──"OK <code>"──> approved ──ttl──> expired
                        │  └──"NO" / 3 wrong codes──> denied       │
                        │──no answer in time──> expired             │
                        └──────────────── revoke ──> revoked <──────┘

Rules the keeper enforces (each refusal is audited):

* a name is requestable only when it matches ``allow`` and no ``deny``
  pattern (nothing is requestable by default);
* at most ``max_pending`` open questions and ``max_requests_per_hour``
  requests per Unix user, and one live grant per caller and secret;
* only a VERIFIED reply (see ``_grant_channel``) to this grant's own
  question counts, each reply is used once, and the code is one-time: it
  belongs to one grant and only moves it out of ``pending``;
* the answer must satisfy every approval factor (``_grant_factor``: by
  default the code AND a code from the operator's authenticator app), and
  a request is refused while a factor is not ready;
* the clock starts at approval; a release needs an approved, unexpired
  grant held by the same Unix user and agent name that asked.

The keeper decrypts with whatever key its own process holds. Run under a
dedicated account (``_grant_broker``) the agents cannot decrypt at all;
run in the caller's own process it is bookkeeping, not a barrier.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from ._common import SecretError
from ._grant_channel import EVENT_PREFIX, ApprovalChannel, Ask, ChannelError
from ._grant_factor import ApprovalFactor, load_factors, parse_decision
from ._grant_model import (
    APPROVED,
    DENIED,
    EXPIRED,
    FAILED,
    MAX_BAD_CODES,
    PENDING,
    REVOKED,
    Caller,
    Grant,
    GrantSettings,
    GrantState,
    clean_reason,
    format_ttl,
    hash_code,
    live,
    new_code,
    new_grant_id,
    parse_ttl,
    secret_name,
)


class GrantEngine:
    """Keeps the grants of one state directory.

    Parameters
    ----------
    settings : GrantSettings
    channel : ApprovalChannel, optional
        Needed by :meth:`request` and :meth:`poll`.
    clock : callable returning epoch seconds
    factors : sequence of ApprovalFactor, optional
        What an answer must prove; default: ``settings.factors``.
    """

    def __init__(
        self,
        settings: GrantSettings,
        channel: Optional[ApprovalChannel] = None,
        clock: Callable[[], float] = time.time,
        factors: Optional[Sequence[ApprovalFactor]] = None,
    ):
        self.settings = settings
        self.channel = channel
        self.clock = clock
        self.state = GrantState(settings.dir)
        self.factors = list(factors) if factors is not None else load_factors(settings)

    # ------------------------------------------------------------ internals
    def _close(self, grant: Grant, state: str, why: str, now: float, **detail) -> None:
        grant.state = state
        grant.closed_at = now
        grant.close_reason = why
        self.state.save(grant)
        self.state.audit(state, now, grant=grant, reason=why, **detail)

    def _sweep(self, grants: List[Grant], now: float) -> None:
        for g in grants:
            if g.state == PENDING and now >= g.ask_deadline:
                self._close(g, EXPIRED, "not answered in time", now)
            elif (
                g.state == APPROVED and g.expires_at is not None and now >= g.expires_at
            ):
                self._close(g, EXPIRED, "ttl elapsed", now)

    def _refuse(self, now, caller, name, why, notes=()) -> SecretError:
        self.state.audit("request-refused", now, caller=caller, name=name, reason=why)
        return SecretError(f"request refused: {why}", list(notes))

    def _ciphertext(self, name: str) -> Path:
        return self.settings.store / name

    # -------------------------------------------------------------- request
    def request(
        self, name: str, reason: str, ttl: "str | int | None", caller: Caller
    ) -> Grant:
        """Open a grant for ``name`` and ask the operator.

        Returns the pending grant (it never carries the code). Raises
        :class:`SecretError` on any refusal, or when the question could not
        be sent (the grant is then closed as ``failed``).
        """
        name = secret_name(name)
        reason = clean_reason(reason)
        ttl_s = parse_ttl(ttl) if ttl is not None else self.settings.default_ttl_s
        if self.channel is None:
            raise ChannelError("no approval channel: a grant cannot be requested")
        with self.state.locked():
            now = self.clock()
            grants = self.state.load_all()
            self._sweep(grants, now)
            if ttl_s > self.settings.max_ttl_s:
                raise self._refuse(
                    now,
                    caller,
                    name,
                    f"ttl {format_ttl(ttl_s)} exceeds the limit "
                    f"{format_ttl(self.settings.max_ttl_s)}",
                )
            if not self.settings.requestable(name):
                raise self._refuse(
                    now,
                    caller,
                    name,
                    f"'{name}' is not on the requestable list",
                    [
                        "  the keeper's config lists what may be asked for "
                        "(secret_grants.allow / deny)"
                    ],
                )
            if not self._ciphertext(name).is_file():
                raise self._refuse(
                    now, caller, name, f"no restricted secret named '{name}'"
                )
            mine = [g for g in grants if g.uid == caller.uid]
            dup = [g for g in live(mine) if g.agent == caller.agent and g.name == name]
            if dup:
                raise self._refuse(
                    now,
                    caller,
                    name,
                    f"grant {dup[0].id} for '{name}' is already {dup[0].state}",
                )
            if sum(g.state == PENDING for g in mine) >= self.settings.max_pending:
                raise self._refuse(
                    now,
                    caller,
                    name,
                    f"{self.settings.max_pending} requests are already waiting "
                    "for the operator",
                )
            for factor in self.factors:
                if factor.unready():
                    raise self._refuse(
                        now,
                        caller,
                        name,
                        f"approval factor '{factor.name}' is not ready: "
                        f"{factor.unready()}",
                    )
            recent = sum(g.created_at > now - 3600 for g in mine)
            if recent >= self.settings.max_requests_per_hour:
                raise self._refuse(
                    now,
                    caller,
                    name,
                    f"rate limit: {self.settings.max_requests_per_hour} "
                    "requests per hour",
                )

            grant_id = new_grant_id(now)
            code = new_code()
            grant = Grant(
                id=grant_id,
                name=name,
                agent=caller.agent,
                uid=caller.uid,
                pid=caller.pid,
                host=caller.host,
                reason=reason,
                ttl_s=ttl_s,
                state=PENDING,
                code_hash=hash_code(grant_id, code),
                event_id=EVENT_PREFIX + grant_id,
                created_at=now,
                ask_deadline=now + self.settings.approval_window_s,
            )
            self.state.save(grant)
            self.state.audit(
                "requested",
                now,
                grant=grant,
                caller=caller,
                reason_given=reason,
                ttl=format_ttl(ttl_s),
            )
            try:
                self.channel.ask(
                    Ask(
                        grant_id=grant.id,
                        event_id=grant.event_id,
                        name=name,
                        agent=caller.agent,
                        host=caller.host,
                        reason=reason,
                        ttl_s=ttl_s,
                        code=code,
                        answer_within_s=self.settings.approval_window_s,
                        factors=tuple(f.name for f in self.factors),
                    )
                )
            except Exception as exc:  # a plug-in may raise anything
                self._close(grant, FAILED, "the operator could not be asked", now)
                raise ChannelError(
                    f"grant {grant.id} closed: the operator could not be asked",
                    [f"  {getattr(exc, 'message', type(exc).__name__)}"],
                ) from None
            finally:
                del code
            self.state.audit("asked", now, grant=grant, event_id=grant.event_id)
            return grant

    # ----------------------------------------------------------------- poll
    def _due(self, now: float) -> bool:
        marker = self.state.dir / ".last-poll"
        try:
            if now - marker.stat().st_mtime < self.settings.poll_interval_s:
                return False
        except FileNotFoundError:
            pass
        marker.touch(mode=0o600)
        return True

    def poll(self, force: bool = False) -> List[Grant]:
        """Read the channel and settle pending grants; return those settled.

        The channel is read at most once per ``poll_interval`` unless
        ``force``. A channel that cannot be read changes nothing.
        """
        changed: List[Grant] = []
        with self.state.locked():
            now = self.clock()
            grants = self.state.load_all()
            self._sweep(grants, now)
            pending = {g.event_id: g for g in grants if g.state == PENDING}
            if not pending or self.channel is None:
                return changed
            if not force and not self._due(time.time()):
                return changed
            since = min(g.created_at for g in pending.values()) - 60
            for reply in self.channel.replies(since):
                grant = pending.get(reply.event_id)
                if grant is None or grant.state != PENDING:
                    continue
                if reply.reply_id in grant.seen_replies:
                    continue
                grant.seen_replies.append(reply.reply_id)
                verdict, code, totp_code = parse_decision(reply.text)
                if not reply.verified:
                    self.state.save(grant)
                    self.state.audit(
                        "reply-ignored",
                        now,
                        grant=grant,
                        reply_id=reply.reply_id,
                        reason="not a verified reply to this request",
                    )
                    continue
                if verdict == "deny":
                    self._close(
                        grant,
                        DENIED,
                        "denied by the operator",
                        now,
                        reply_id=reply.reply_id,
                    )
                elif verdict == "approve":
                    # Every factor sees the answer, even after one refused: a
                    # factor that uses up what it is shown must do so here too.
                    proof = {"code": code, "totp": totp_code}
                    seen = [(f.name, f.verify(grant, proof, now)) for f in self.factors]
                    refused = [(n, v) for n, v in seen if not v.ok]
                    if not refused:
                        grant.state = APPROVED
                        grant.approved_at = now
                        grant.expires_at = now + grant.ttl_s
                    elif any(v.counts for _, v in refused):
                        grant.bad_codes += 1
                    self.state.save(grant)
                    self.state.audit(
                        "reply-ignored" if refused else "approved",
                        now,
                        grant=grant,
                        reply_id=reply.reply_id,
                        factors=[n for n, _ in seen],
                        reason="; ".join(f"{n}: {v.reason}" for n, v in refused)
                        or None,
                        bad_codes=grant.bad_codes or None,
                    )
                    if refused and grant.bad_codes >= MAX_BAD_CODES:
                        self._close(grant, DENIED, "too many wrong codes", now)
                else:
                    self.state.save(grant)
                    self.state.audit(
                        "reply-ignored",
                        now,
                        grant=grant,
                        reply_id=reply.reply_id,
                        reason='first line is neither "OK <code>" nor "NO"',
                    )
                    continue
                if grant.state != PENDING:
                    changed.append(grant)
        return changed

    # --------------------------------------------------------------- status
    def status(
        self, caller: Optional[Caller] = None, include_closed: bool = False
    ) -> List[Grant]:
        """Grants, oldest first; with ``caller`` only that caller's."""
        with self.state.locked():
            now = self.clock()
            grants = self.state.load_all()
            self._sweep(grants, now)
        if caller is not None:
            grants = [g for g in grants if g.belongs_to(caller)]
        return grants if include_closed else live(grants)

    # ----------------------------------------------------------------- read
    def read(self, name: str, caller: Caller) -> bytes:
        """The secret's exact bytes, while ``caller`` holds an approved,
        unexpired grant for it. Every attempt is audited."""
        from ._decrypt import staged_plaintext

        name = secret_name(name)
        with self.state.locked():
            now = self.clock()
            grants = self.state.load_all()
            self._sweep(grants, now)
            mine = [g for g in grants if g.name == name and g.belongs_to(caller)]
            grant = next((g for g in mine if g.state == APPROVED), None)
            if grant is None:
                last = mine[-1] if mine else None
                why = (
                    f"grant {last.id} is {last.state}"
                    + (f" ({last.close_reason})" if last.close_reason else "")
                    if last
                    else "no grant"
                )
                self.state.audit(
                    "read-refused", now, caller=caller, name=name, reason=why
                )
                raise SecretError(
                    f"no approved grant for '{name}': {why}",
                    [
                        "  ask for one:  scitex-security secret request NAME "
                        "--reason '...' --ttl 30m"
                    ],
                )
            if not self._ciphertext(name).is_file():
                self.state.audit(
                    "read-refused",
                    now,
                    grant=grant,
                    caller=caller,
                    reason="the secret is no longer in the store",
                )
                raise SecretError(f"restricted secret '{name}' is not in the store")
            try:
                with staged_plaintext(self.settings.store, name) as tmp:
                    data = tmp.read_bytes()
            except SecretError:
                self.state.audit(
                    "read-refused",
                    now,
                    grant=grant,
                    caller=caller,
                    reason="decryption failed",
                )
                raise SecretError(
                    f"the keeper could not decrypt '{name}' "
                    "(it does not hold the restricted key)"
                ) from None
            grant.reads += 1
            self.state.save(grant)
            self.state.audit(
                "released",
                now,
                grant=grant,
                caller=caller,
                reads=grant.reads,
                seconds_left=int(grant.expires_at - now),
            )
            return data

    # --------------------------------------------------------------- revoke
    def revoke(
        self,
        selector: Optional[str],
        caller: Caller,
        everything: bool = False,
        dry_run: bool = False,
    ) -> List[Grant]:
        """Close live grants now: by grant id, by secret name, or all.

        Anyone who can reach the keeper may revoke: closing access is always
        the safe direction. ``dry_run`` returns what would be closed and
        changes nothing.
        """
        with self.state.locked():
            now = self.clock()
            grants = self.state.load_all()
            self._sweep(grants, now)
            if everything:
                hits = live(grants)
            else:
                if not selector:
                    raise SecretError(
                        "name a grant id or a secret, or use --all", code=2
                    )
                wanted = (
                    selector if selector.startswith("g-") else secret_name(selector)
                )
                hits = [g for g in live(grants) if wanted in (g.id, g.name)]
            if dry_run:
                return hits
            for g in hits:
                g.state = REVOKED
                g.closed_at = now
                g.close_reason = f"revoked by {caller.agent}"
                self.state.save(g)
                self.state.audit(REVOKED, now, grant=g, caller=caller)
            return hits


__all__ = ["GrantEngine", "parse_decision"]  # parse_decision: re-exported

# EOF
