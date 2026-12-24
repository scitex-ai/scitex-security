"""scitex_security.secret._grant_use: uses never stall the keeper, and every
use leaves an audit record.

A REAL keeper process serves a use that hangs on a slow upstream; other
callers, the operator's revoke, and a second use of the same grant must be
answered at once. No mocks; dummy secrets only.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time

import pytest
from _grant_fixtures import CALLER, events, ge, refusal  # noqa: F401
from _grant_keeper_fixtures import keeper, start_keeper  # noqa: F401
from _use_fixtures import approve, keeper_engine, op, store
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

from scitex_security.secret._grant_use import UseLimiter

NAME = "tmp-api"
REASON = "update the dummy record"


@pytest.fixture
def slow_use(ge, upstreams, start_keeper):
    """(keeper, upstream, background use hanging on /slowheaders)."""
    ca, good, *_ = upstreams
    ge.write_config(
        upstream_ca_file=str(ca.pem),
        upstream_private_ok=["127.0.0.1/32", "::1/128"],
        http_timeout="25s",
    )
    k = start_keeper()
    policy = ge.root / "policy.json"
    policy.write_text(json.dumps(http_policy(good.port)))
    k.agent(
        "encrypt",
        "--restricted",
        "-t",
        f"{NAME}.gpg",
        "--policy",
        str(policy),
        data=TOKEN,
    )
    k.agent("request", NAME, "--reason", REASON)
    k.approve()
    k.agent("grant-status")
    hanging = subprocess.Popen(
        [sys.executable, "-m", "scitex_security", "secret", "exec-http", NAME, "GET", "/slowheaders"],
        env=k.agent_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )  # fmt: skip
    deadline = time.monotonic() + 30
    while not good.seen() and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        yield k, good, hanging
    finally:
        hanging.wait(timeout=60)


def _timed(call):
    started = time.monotonic()
    result = call()
    return result, time.monotonic() - started


def test_other_callers_are_answered_while_a_use_hangs(slow_use):
    # Arrange
    k, _, _ = slow_use
    # Act
    other, waited = _timed(lambda: k.agent("grant-status", agent="agent-b"))
    # Assert
    assert (other.returncode, waited < 15) == (0, True)


def test_a_second_use_of_the_same_grant_is_refused_at_once(slow_use):
    # Arrange
    k, _, _ = slow_use
    # Act
    second, waited = _timed(lambda: k.agent("exec-http", NAME, "GET", "/zones/z1"))
    # Assert
    assert (
        second.returncode,
        b"still in flight" in second.stderr,
        waited < 15,
    ) == (1, True, True)


def test_the_operator_can_revoke_while_a_use_hangs(slow_use):
    # Arrange
    k, _, _ = slow_use
    # Act
    revoked, waited = _timed(lambda: k.agent("revoke", NAME))
    # Assert
    assert (revoked.stdout.strip(), waited < 15) == (b"1", True)


def test_the_limiter_refuses_beyond_its_total_and_per_grant():
    # Arrange
    limiter = UseLimiter(total=2)
    outcomes = []
    # Act
    with limiter.slot("a"):
        outcomes.append(refusal(limiter.slot("a").__enter__) is not None)
        with limiter.slot("b"):
            outcomes.append(refusal(limiter.slot("c").__enter__) is not None)
    with limiter.slot("a"):
        outcomes.append(True)
    # Assert
    assert outcomes == [True, True, True]


def test_a_failure_that_is_not_a_refusal_is_still_audited(ge, upstreams):
    # Arrange: a resolver that breaks in an unexpected way
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca)
    store(ge, engine, NAME, TOKEN, http_policy(good.port))
    approve(engine, channel, NAME)

    engine.resolve = lambda *_: None  # not a list of addresses
    # Act
    try:
        op(engine, NAME, "http.forward", method="GET", path="/zones/z1")
        raised = None
    except Exception as exc:  # noqa: BLE001 - the point is that it is not a refusal
        raised = type(exc).__name__
    # Assert
    last = engine.state.read_audit()[-1]
    assert (raised, last["event"], last["reason"]) == (
        "TypeError",
        "use-failed",
        "TypeError",
    )


def test_a_use_that_hangs_resolving_ends_at_the_deadline(ge, upstreams):
    # Arrange: a resolver that never answers in time
    ca, good, *_ = upstreams
    engine, channel, _ = keeper_engine(ge, ca, http_timeout_s=2)
    store(ge, engine, NAME, TOKEN, http_policy(good.port))
    approve(engine, channel, NAME)
    engine.resolve = lambda *_: time.sleep(30)
    started = time.monotonic()
    # Act
    exc = refusal(op, engine, NAME, "http.forward", method="GET", path="/zones/z1")
    # Assert
    assert ("took too long" in exc.message, time.monotonic() - started < 6) == (
        True,
        True,
    )
