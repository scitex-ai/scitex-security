#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_settle.py

"""Apply one answer from the approval channel to one pending grant.

Kept apart from the engine so that the order of the checks reads in one
place: seen before, verified by the channel, deny, approve by every factor.
"""

from __future__ import annotations

from ._common import SecretError
from ._grant_factor import parse_decision
from ._grant_model import APPROVED, DENIED, MAX_BAD_CODES, PENDING, Grant


def _ignored(engine, grant: Grant, reply, now: float, why: str, **detail) -> None:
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


def settle_reply(engine, grant: Grant, reply, now: float) -> bool:
    """Apply ``reply`` to ``grant``; True when the grant left ``pending``.

    Call with the state lock held. A reply is looked at once; only a reply
    the channel verified can decide anything; every factor sees an
    approving answer even after one refused it, so that a factor which
    uses up what it is shown (an authenticator code) does so here too.
    """
    if grant.state != PENDING or reply.reply_id in grant.seen_replies:
        return False
    grant.seen_replies.append(reply.reply_id)
    verdict, code, totp_code = parse_decision(reply.text)
    if not reply.verified:
        _ignored(engine, grant, reply, now, "not a verified reply to this request")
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
        return False
    # The thread binds only on a channel that says it binds replies that way.
    binds = getattr(engine.channel, "binds_replies", False) is True
    thread = str(getattr(reply, "thread", "") or "") if binds else ""
    proof = {"code": code, "totp": totp_code, "thread": thread}
    seen = [(f.name, f.verify(grant, proof, now)) for f in engine.factors]
    for _name, verdict_ in seen:
        if verdict_.alert:
            _alert(engine, verdict_.alert, now)
    refused = [(n, v) for n, v in seen if not v.ok]
    if not refused:
        grant.state = APPROVED
        grant.approved_at = now
        grant.expires_at = now + grant.ttl_s
        engine.state.save(grant)
        engine.state.audit(
            "approved",
            now,
            grant=grant,
            reply_id=reply.reply_id,
            factors=[n for n, _ in seen],
            expires_at_epoch=int(grant.expires_at),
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
    if grant.bad_codes >= MAX_BAD_CODES:
        engine._close(grant, DENIED, "too many wrong codes", now)
        return True
    return False


__all__ = ["bind_question", "settle_reply"]

# EOF
