"""Console review uses the real Keeper factors and socket peer checks.

The operator picks a grant on the console page and types his authenticator
code; no code from a mail. Real engine, real TOTP store, real audit log;
the channel is the test channel that records questions.
"""

import json
import os
import socket

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    FakeChannel,
    app_code,
    ge,
    refusal_text,
    stored,
    two_factor,
)

from scitex_security.secret._grant_broker import _answer
from scitex_security.secret._grant_review import review

REASON = "a test-only provider operation"
CONSOLE = CALLER.__class__("operator-1", os.getuid(), os.getpid(), "console-host")


def _audit(engine, event: str) -> dict:
    return next(r for r in engine.state.read_audit() if r["event"] == event)


def test_review_approves_with_the_authenticator_code_alone(two_factor):
    # Arrange
    _, engine, _, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    proof = {"grant_id": grant.id, "totp": app_code(clock)}
    # Act
    answer = review(engine, "review.approve", proof, CONSOLE)
    console, approved = _audit(engine, "console-review"), _audit(engine, "approved")
    # Assert
    assert (
        answer,
        console["by_agent"],
        console["via"],
        approved["via"],
        approved["factors"],
    ) == (
        {"state": "approved", "grant_id": grant.id},
        "operator-1",
        "console",
        "console",
        ["code", "totp"],
    )


def test_review_never_records_the_codes(two_factor):
    # Arrange
    env, engine, channel, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    code = app_code(clock)
    request_code = channel.asked[-1].code
    proof = {"grant_id": grant.id, "totp": code, "request_code": request_code}
    # Act
    answer = review(engine, "review.approve", proof, CONSOLE)
    log = (env.state / "audit.jsonl").read_text()
    # Assert
    assert (code in log, request_code in log, answer["state"]) == (
        False,
        False,
        "approved",
    )


def test_review_still_checks_a_request_code_that_is_sent(two_factor):
    # Arrange
    _, engine, _, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    proof = {"grant_id": grant.id, "totp": app_code(clock), "request_code": "AAAABBBB"}
    # Act
    answer = review(engine, "review.approve", proof, CONSOLE)
    # Assert
    assert (answer["state"], "code: wrong code" in answer["reason"]) == (
        "pending",
        True,
    )


def test_review_keeps_the_grant_pending_when_the_authenticator_code_is_wrong(
    two_factor,
):
    # Arrange
    _, engine, _, _ = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    # Act
    answer = review(
        engine, "review.approve", {"grant_id": grant.id, "totp": "000000"}, CONSOLE
    )
    # Assert
    assert (answer["state"], "totp:" in answer["reason"]) == ("pending", True)


def test_review_refuses_a_code_older_than_the_console_window(two_factor):
    # Arrange: a code from 90 s ago would still count by mail (5 minutes).
    _, engine, _, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    old = app_code(clock)
    clock.advance(90)
    # Act
    answer = review(engine, "review.approve", {"grant_id": grant.id, "totp": old}, CONSOLE)
    # Assert
    assert (answer["state"], "wrong or expired" in answer["reason"]) == (
        "pending",
        True,
    )


def test_review_code_cannot_be_used_again_for_another_grant(two_factor):
    # Arrange
    _, engine, _, clock = two_factor
    first = engine.request("tmp-token", REASON, "2m", CALLER)
    code = app_code(clock)
    review(engine, "review.approve", {"grant_id": first.id, "totp": code}, CONSOLE)
    second = engine.request("tmp-token", REASON, "2m", CALLER.__class__(
        "agent-b", CALLER.uid, CALLER.pid, CALLER.host
    ))
    # Act
    answer = review(engine, "review.approve", {"grant_id": second.id, "totp": code}, CONSOLE)
    # Assert
    assert (answer["state"], "already used" in answer["reason"]) == ("pending", True)


class TellingChannel(FakeChannel):
    """The test channel, able to tell the operator why an answer failed."""

    def __init__(self):
        super().__init__()
        self.rejections: list = []

    def reject(self, grant, reply, text: str) -> str:
        self.rejections.append(text)
        return f"<notice-{len(self.rejections)}@example.invalid>"


def test_only_a_channel_answer_is_explained_by_mail_not_a_console_one(two_factor):
    # Arrange
    env, _, _, clock = two_factor
    channel = TellingChannel()
    engine = env.engine(channel, clock, factors=("code", "totp"))
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    review(engine, "review.approve", {"grant_id": grant.id, "totp": "000000"}, CONSOLE)
    after_console = len(channel.rejections)
    channel.deliver(grant.event_id, f"OK {channel.asked[-1].code} 000000")
    # Act
    engine.poll(force=True)
    # Assert
    assert (after_console, len(channel.rejections)) == (0, 1)


def test_review_deny_refuses_with_one_tap_and_is_audited(two_factor):
    # Arrange
    _, engine, _, _ = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    # Act
    answer = review(engine, "review.deny", {"grant_id": grant.id}, CONSOLE)
    row = _audit(engine, "console-deny")
    # Assert
    assert (answer["state"], row["by_agent"], row["grant"], row["via"]) == (
        "denied",
        "operator-1",
        grant.id,
        "console",
    )


@pytest.mark.parametrize("grant_id", ["", "g-1", None, "g-20260101000000-zzzzzzzz"])
def test_review_needs_a_well_formed_grant_id(two_factor, grant_id):
    # Arrange
    _, engine, _, clock = two_factor
    engine.request("tmp-token", REASON, "2m", CALLER)
    proof = {"grant_id": grant_id, "totp": app_code(clock)}
    # Act
    refusal = refusal_text(review, engine, "review.approve", proof, CONSOLE)
    # Assert
    assert refusal == "the console must name one grant ID"


def test_review_refuses_a_grant_that_is_no_longer_pending(two_factor):
    # Arrange
    _, engine, _, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    review(engine, "review.deny", {"grant_id": grant.id}, CONSOLE)
    proof = {"grant_id": grant.id, "totp": app_code(clock)}
    # Act
    refusal = refusal_text(review, engine, "review.approve", proof, CONSOLE)
    # Assert
    assert refusal == "the grant is no longer pending"


def test_review_refuses_to_approve_without_the_authenticator_factor(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    proof = {"grant_id": grant.id, "totp": "123456"}
    # Act
    refusal = refusal_text(review, engine, "review.approve", proof, CALLER)
    # Assert
    assert "needs the authenticator factor" in refusal


def test_a_channel_reply_cannot_borrow_the_console_binding(two_factor):
    # Arrange: six digits by a channel that does not bind replies by thread.
    _, engine, channel, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    channel.deliver(grant.event_id, app_code(clock))
    # Act
    engine.poll(force=True)
    # Assert
    assert engine.status(CALLER)[0].state == "pending"


@pytest.mark.parametrize("operation", ["read", "put", "revoke", "history", "request"])
def test_review_socket_role_refuses_other_operations(ge, operation):
    # Arrange
    engine = ge.engine()
    caller, responder = socket.socketpair()
    message = {"v": 2, "op": operation, "agent": "console-operator"}
    # Act
    with caller, responder:
        caller.sendall(json.dumps(message).encode() + b"\n")
        _answer(
            engine,
            responder,
            {"allowed": None, "relay": set(), "admin": set(), "review": {os.getuid()}},
        )
        answer = json.loads(caller.recv(65536))
    # Assert
    assert (answer["ok"], answer["error"]) == (
        False,
        f"{operation}: not available to a review account",
    )
