#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_settle.py

"""Apply the answers from the approval channel to the grants they answer.

Kept apart from the engine so that the order of the checks reads in one
place: seen before, verified by the channel, deny, approve by every factor.
Every outcome is noted on the grant (``Grant.notes``: the agent sees why),
and a verified answer that did not count is explained to the operator at
once (``_grant_reject``).
"""

from __future__ import annotations

import time

from ._common import SecretError
from ._grant_factor import parse_decision
from ._grant_model import (
    ANSWER_GRACE_S,
    APPROVED,
    DENIED,
    EXPIRED,
    MAX_BAD_CODES,
    PENDING,
    Grant,
)
from ._grant_reject import kinds, reject

#: A verified answer this long after its request lapsed is still explained
#: to the operator (it can no longer approve anything).
LATE_ANSWER_S = 3600
NOT_ANSWERED = "not answered in time"


def _ignored(
    engine, grant: Grant, reply, now: float, why: str, event="refused", **detail
) -> None:
    grant.note(now, event, why)
    engine.state.save(grant)
    engine.state.audit(
        "reply-ignored", now, grant=grant, reply_id=reply.reply_id, reason=why, **detail
    )


def _alert(engine, text: str, now: float) -> None:
    """Tell the operator, through the channel if it can, that a factor has
    locked itself. Never lets a failed alert stop the keeper."""
    engine.state.audit("factor-locked", now, reason=text)
    alert = getattr(engine.channel, "alert", None)
    if alert is None:
        return
    try:
        alert(text)
    except SecretError as exc:
        engine.state.audit("alert-failed", now, reason=exc.message)


def bind_question(channel, grant: Grant, ref) -> bool:
    """Keep the reference the channel gave the question, when the channel
    binds replies by thread; True when the grant changed."""
    binds = getattr(channel, "binds_replies", False) is True
    if binds and isinstance(ref, str) and ref:
        grant.question_ref = ref
        return True
    return False


def settle_reply(
    engine,
    grant: Grant,
    reply,
    now: float,
    *,
    bound_grant: str = "",
    totp_max_age_s: "int | None" = None,
) -> bool:
    """Apply ``reply`` to ``grant``; True when the grant left ``pending``.

    Call with the state lock held. A reply is looked at once; only a reply
    the channel verified can decide anything; every factor sees an
    approving answer even after one refused it, so that a factor which
    uses up what it is shown (an authenticator code) does so here too.

    ``bound_grant`` and ``totp_max_age_s`` are for the operator console
    only (``_grant_review``): the grant the operator chose on the page, and
    the narrower authenticator window of an answer that did not travel by
    mail. Channel replies never set them (``settle_all``).
    """
    if reply.reply_id in grant.seen_replies:
        return False
    if grant.state != PENDING:
        _late(engine, grant, reply, now)
        return False
    grant.seen_replies.append(reply.reply_id)
    verdict, code, totp_code = parse_decision(reply.text)
    if not reply.verified:
        why = "not a verified reply to this request"
        _ignored(engine, grant, reply, now, why, event="ignored")
        return False
    if verdict == "deny":
        engine._close(
            grant, DENIED, "denied by the operator", now, reply_id=reply.reply_id
        )
        return True
    if verdict != "approve":
        _ignored(
            engine,
            grant,
            reply,
            now,
            'first line is neither the authenticator code ("123456", '
            '"OK <code> 123456") nor "NO"',
        )
        reject(engine, grant, reply, ["unreadable"], now)
        return False
    # The thread binds only on a channel that says it binds replies that way.
    binds = getattr(engine.channel, "binds_replies", False) is True
    thread = str(getattr(reply, "thread", "") or "") if binds else ""
    proof = {"code": code, "totp": totp_code, "thread": thread}
    if bound_grant:
        proof.update(bound_grant=bound_grant, thread="")
    if totp_max_age_s:
        proof["totp_max_age_s"] = int(totp_max_age_s)
    seen = [(f.name, f.verify(grant, proof, now)) for f in engine.factors]
    for _name, verdict_ in seen:
        if verdict_.alert:
            _alert(engine, verdict_.alert, now)
    refused = [(n, v) for n, v in seen if not v.ok]
    if not refused:
        grant.state = APPROVED
        grant.approved_at = now
        grant.expires_at = now + grant.ttl_s
        grant.note(now, APPROVED, "approved by the operator")
        engine.state.save(grant)
        engine.state.audit(
            "approved",
            now,
            grant=grant,
            reply_id=reply.reply_id,
            factors=[n for n, _ in seen],
            expires_at_epoch=int(grant.expires_at),
            via="console" if bound_grant else None,
        )
        return True
    if any(v.counts for _, v in refused):
        grant.bad_codes += 1
    _ignored(
        engine,
        grant,
        reply,
        now,
        "; ".join(f"{n}: {v.reason}" for n, v in refused),
        factors=[n for n, _ in seen],
        bad_codes=grant.bad_codes or None,
    )
    keys = kinds(refused)
    # The console shows the reason on the page it was typed into: no mail.
    explain = not bound_grant
    if grant.bad_codes >= MAX_BAD_CODES:
        engine._close(grant, DENIED, "too many wrong codes", now)
        if explain:
            reject(engine, grant, reply, keys + ["too_many"], now, final=True)
        return True
    if explain:
        reject(engine, grant, reply, keys, now)
    return False


def _late(engine, grant: Grant, reply, now: float) -> None:
    """A verified answer to a request that lapsed unanswered: approves
    nothing, but the operator is told so instead of hearing nothing."""
    lapsed = grant.state == EXPIRED and grant.close_reason == NOT_ANSWERED
    if not (lapsed and reply.verified):
        return
    grant.seen_replies.append(reply.reply_id)
    _ignored(engine, grant, reply, now, "answered after the request had lapsed")
    reject(engine, grant, reply, ["late"], now, final=True)


def settle_all(engine, grants, now: float, force: bool, changed: list) -> None:
    """Read the channel (when due) and apply each reply to its grant."""
    late = now - LATE_ANSWER_S - ANSWER_GRACE_S
    open_ = {
        g.event_id: g
        for g in grants
        if g.state == PENDING
        or (
            g.state == EXPIRED
            and g.close_reason == NOT_ANSWERED
            and (g.closed_at or 0) >= late
        )
    }
    if not open_ or engine.channel is None:
        return
    # A request about to lapse is read now, whatever the poll interval.
    closing = any(
        g.state == PENDING and now >= g.ask_deadline + ANSWER_GRACE_S
        for g in open_.values()
    )
    if not force and not closing and not engine._due(time.time()):
        return
    since = min(g.created_at for g in open_.values()) - 60
    for reply in engine.channel.replies(since):
        grant = open_.get(reply.event_id)
        if grant is not None and settle_reply(engine, grant, reply, now):
            changed.append(grant)


__all__ = ["bind_question", "settle_all", "settle_reply"]

# EOF
