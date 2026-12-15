"""Least-privilege review operations for a deployment's operator console."""

from __future__ import annotations

import re
from uuid import uuid4

from ._common import SecretError
from ._grant_channel import Reply
from ._grant_engine import GrantEngine
from ._grant_model import PENDING, Caller
from ._grant_settle import settle_reply

REVIEW_OPS = ("review.pending", "review.approve")


def review(engine: GrantEngine, operation: str, payload: dict, caller: Caller) -> dict:
    """List pending requests or submit one proof through the existing factors."""
    if operation not in REVIEW_OPS:
        raise SecretError(f"{operation}: not available to a review account")
    with engine.state.locked():
        now = engine.clock()
        grants = engine.state.load_all()
        engine._sweep(grants, now)
        pending = [grant for grant in grants if grant.state == PENDING]
        if operation == "review.pending":
            return {"grants": [grant.public(now) for grant in pending[-50:]]}
        return _approve(engine, pending, payload, caller, now)


def _approve(
    engine: GrantEngine, pending: list, payload: dict, caller: Caller, now: float
) -> dict:
    if not {"code", "totp"} <= {factor.name for factor in engine.factors}:
        raise SecretError("console approval requires both the request code and TOTP")

    grant_id = payload.get("grant_id")
    code = payload.get("request_code")
    totp = payload.get("totp")
    if (
        not isinstance(grant_id, str)
        or not re.fullmatch(r"g-[0-9]{14}-[a-f0-9]{8}", grant_id)
        or not isinstance(code, str)
        or not re.fullmatch(r"[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}", code)
        or not isinstance(totp, str)
        or not re.fullmatch(r"[0-9]{6}", totp)
    ):
        raise SecretError(
            "console approval needs a grant ID, request code and six-digit TOTP"
        )

    grant = next((grant for grant in pending if grant.id == grant_id), None)
    if grant is None:
        raise SecretError("the grant is no longer pending")
    reply_id = f"console:{uuid4().hex}"
    engine.state.audit(
        "console-review",
        now,
        grant=grant,
        caller=caller,
        reply_id=reply_id,
        op="review.approve",
    )
    settle_reply(
        engine, grant, Reply(grant.event_id, reply_id, True, f"OK {code} {totp}"), now
    )
    return {"state": grant.state, "grant_id": grant.id}
