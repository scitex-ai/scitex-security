"""scitex_security.secret._grant_hints: every refused request is an explicit
error naming the reason AND what to do instead. Real engine, real gpg,
injected clock; dummy values only.
"""

from __future__ import annotations

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    FakeChannel,
    FakeClock,
    ge,
    refusal,
    stored,
)

REASON = "rotate the dummy record"


def _engine(stored, **changes):
    return stored.engine(FakeChannel(), FakeClock(), **changes)


def _said(exc) -> str:
    return exc.message + "\n" + "\n".join(str(n) for n in exc.notes)


@pytest.mark.parametrize(
    "name, ttl, changes, said",
    [
        ("dns-other", "30m", {}, "keeper allow dns-other"),
        ("tmp-absent", "30m", {}, "keeper add tmp-absent"),
        ("tmp-token", "9h", {}, "keeper configure --set max_ttl"),
        ("tmp-token", "30m", {"max_requests_per_hour": 0}, "max_requests_per_hour=N"),
    ],
)
def test_a_refused_request_says_why_and_what_to_do(stored, name, ttl, changes, said):
    # Arrange
    engine = _engine(stored, **changes)
    # Act
    exc = refusal(engine.request, name, REASON, ttl, CALLER)
    # Assert
    assert (exc.message.startswith("request refused: "), said in _said(exc)) == (
        True,
        True,
    )


def test_a_second_request_for_a_live_grant_points_to_exec_and_the_grant(stored):
    # Arrange
    engine = _engine(stored)
    first = engine.request("tmp-token", REASON, "30m", CALLER)
    # Act
    exc = refusal(engine.request, "tmp-token", REASON, "30m", CALLER)
    # Assert
    assert ("secret exec tmp-token" in _said(exc), first.id in _said(exc)) == (
        True,
        True,
    )


def test_a_full_question_queue_says_to_wait_for_the_open_one(stored):
    # Arrange
    engine = _engine(stored, max_pending=1)
    engine.request("tmp-token", REASON, "30m", CALLER)
    stored.put("tmp-other.gpg")
    # Act
    exc = refusal(engine.request, "tmp-other", REASON, "30m", CALLER)
    # Assert
    assert "one question at a time" in _said(exc)
