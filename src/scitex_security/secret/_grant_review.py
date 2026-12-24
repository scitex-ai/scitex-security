"""Least-privilege review operations for the operator console.

The console (``scitex_security._django``, served on scitex.ai) reaches the
keeper only through a ``review_users`` account: on the keeper host through
the socket, from another host through ``secret relay-review``. That account
can list pending requests, refuse one, or pass on an approval -- and an
approval still needs a fresh code from the operator's authenticator, whose
secret exists only on the keeper. So whoever holds the review account (an
agent on the web host included) cannot approve anything alone.

The grant is the one the operator picked on the page (``bound_grant``,
``_grant_settle``): no code from a mail is needed. A request code that is
sent anyway must still be this grant's. Every decision is audited with the
console's operator label; no code is ever recorded.
"""

from __future__ import annotations

import re
from uuid import uuid4

from ._common import SecretError
from ._grant_channel import Reply
from ._grant_engine import GrantEngine
from ._grant_model import DENIED, PENDING, Caller
from ._grant_settle import settle_reply

REVIEW_OPS = ("review.pending", "review.approve", "review.deny")
#: What a review request may carry; the relay drops everything else.
REVIEW_FIELDS = ("op", "agent", "grant_id", "totp", "request_code")
_GRANT_ID = re.compile(r"g-[0-9]{14}-[a-f0-9]{8}")
_REQUEST_CODE = re.compile(r"[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}")
_TOTP = re.compile(r"[0-9]{6}")


def review(engine: GrantEngine, operation: str, payload: dict, caller: Caller) -> dict:
    """List pending requests, approve one (authenticator code) or refuse one."""
    if operation not in REVIEW_OPS:
        raise SecretError(f"{operation}: not available to a review account")
    with engine.state.locked():
        now = engine.clock()
        grants = engine.state.load_all()
        engine._sweep(grants, now)
        pending = [grant for grant in grants if grant.state == PENDING]
        if operation == "review.pending":
            return {"grants": [grant.public(now) for grant in pending[-50:]]}
        grant = _pending_grant(pending, payload.get("grant_id"))
        if operation == "review.deny":
            return _deny(engine, grant, caller, now)
        return _approve(engine, grant, payload, caller, now)


def _pending_grant(pending: list, grant_id) -> object:
    if not isinstance(grant_id, str) or not _GRANT_ID.fullmatch(grant_id):
        raise SecretError("the console must name one grant ID")
    grant = next((grant for grant in pending if grant.id == grant_id), None)
    if grant is None:
        raise SecretError("the grant is no longer pending")
    return grant


def _deny(engine: GrantEngine, grant, caller: Caller, now: float) -> dict:
    """Refusing needs no second factor: it can only make the keeper safer."""
    reply_id = f"console:{uuid4().hex}"
    engine.state.audit(
        "console-deny", now, grant=grant, caller=caller, reply_id=reply_id, via="console"
    )
    engine._close(grant, DENIED, "refused on the console", now, reply_id=reply_id)
    return {"state": grant.state, "grant_id": grant.id}


def _approve(
    engine: GrantEngine, grant, payload: dict, caller: Caller, now: float
) -> dict:
    if "totp" not in {factor.name for factor in engine.factors}:
        # Without it the review account alone would approve.
        raise SecretError(
            "console approval needs the authenticator factor (secret_grants.factors)"
        )
    totp = payload.get("totp")
    code = payload.get("request_code") or ""
    if not isinstance(totp, str) or not _TOTP.fullmatch(totp):
        raise SecretError("console approval needs the six-digit authenticator code")
    if not isinstance(code, str) or (code and not _REQUEST_CODE.fullmatch(code)):
        raise SecretError("the request code, when given, has eight characters")
    reply_id = f"console:{uuid4().hex}"
    engine.state.audit(
        "console-review",
        now,
        grant=grant,
        caller=caller,
        reply_id=reply_id,
        op="review.approve",
        via="console",
        with_request_code=bool(code) or None,
    )
    settle_reply(
        engine,
        grant,
        Reply(grant.event_id, reply_id, True, " ".join(("OK", code, totp))),
        now,
        bound_grant=grant.id,
        totp_max_age_s=engine.settings.review_totp_max_age_s,
    )
    answer = {"state": grant.state, "grant_id": grant.id}
    if grant.state == PENDING:
        refused = [n for n in grant.notes if n.get("event") == "refused"]
        answer["reason"] = refused[-1]["reason"] if refused else ""
    elif grant.state == DENIED:
        answer["reason"] = grant.close_reason
    return answer


__all__ = ["REVIEW_FIELDS", "REVIEW_OPS", "review"]
