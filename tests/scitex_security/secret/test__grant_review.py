"""Console review uses the real Keeper factor and socket peer checks."""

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


def test_review_approves_with_both_factors_and_tracks_operator(two_factor):
    # Arrange
    _, engine, channel, clock = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    proof = {
        "grant_id": grant.id,
        "request_code": channel.asked[-1].code,
        "totp": app_code(clock),
    }
    # Act
    answer = review(engine, "review.approve", proof, CALLER)
    row = next(
        event
        for event in engine.state.read_audit()
        if event["event"] == "console-review"
    )
    # Assert
    assert (answer, row["by_uid"], row["op"], not set(proof) & row.keys()) == (
        {"state": "approved", "grant_id": grant.id},
        CALLER.uid,
        "review.approve",
        True,
    )


def test_review_refuses_to_run_with_a_single_configured_factor(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    # Act
    refusal = refusal_text(review, engine, "review.approve", {}, CALLER)
    # Assert
    assert "requires both the request code and TOTP" in refusal


def test_review_keeps_the_grant_pending_when_the_authenticator_code_is_wrong(
    two_factor,
):
    # Arrange
    _, engine, channel, _ = two_factor
    grant = engine.request("tmp-token", REASON, "2m", CALLER)
    proof = {
        "grant_id": grant.id,
        "request_code": channel.asked[-1].code,
        "totp": "000000",
    }
    # Act
    answer = review(engine, "review.approve", proof, CALLER)
    # Assert
    assert answer["state"] == "pending"


@pytest.mark.parametrize("operation", ["read", "put", "revoke", "history"])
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
