"""scitex_security.secret._grant_engine: who a grant belongs to, how often it
releases, what it releases, and how many questions may be open.

Real gpg, a fake approval channel and an injected clock; no mocks; dummy
secrets only. The fixtures elsewhere relax the defaults (one open question,
one read); here the defaults themselves are under test.
"""

from __future__ import annotations

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    HOST_A,
    HOST_B,
    RFC_KEY,
    SECRET,
    FakeChannel,
    FakeClock,
    app_code,
    enroll,
    events,
    ge,
    refusal_text,
    stored,
)

from scitex_security.secret import SecretError
from scitex_security.secret._gpg import decrypt_bytes
from scitex_security.secret._grant_factor import (
    MAX_FAILURES_PER_DAY,
    TotpStore,
    Verdict,
)
from scitex_security.secret._grant_model import GrantSettings, show_code

REASON = "rotate the dummy record"


def _approved_for(env, caller, **changes):
    channel, clock = FakeChannel(), FakeClock()
    engine = env.engine(channel, clock, **changes)
    grant = engine.request("tmp-token", REASON, "30m", caller)
    channel.approve(channel.asked[0])
    engine.poll(force=True)
    return engine, channel, clock, grant


# ------------------------------------------------------- who a grant belongs to
def test_a_grant_asked_through_one_relay_client_is_invisible_to_another(stored):
    # Arrange: K1. host-b uses the very same agent name as host-a.
    engine, _channel, _clock, grant = _approved_for(stored, HOST_A)
    # Act
    stolen = refusal_text(engine.read, "tmp-token", HOST_B)
    seen = engine.status(HOST_B, include_closed=True)
    closed = engine.revoke("tmp-token", HOST_B, own_only=True)
    # Assert
    assert (stolen, seen, closed, engine.read("tmp-token", HOST_A)) == (
        "no approved grant for 'tmp-token.gpg': no grant",
        [],
        [],
        SECRET,
    )


def test_the_question_names_the_relay_client_not_what_the_request_said(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    # Act
    grant = engine.request("tmp-token", REASON, "30m", HOST_A)
    # Assert
    assert (channel.asked[0].host, grant.client, grant.host) == (
        "host-a",
        "host-a",
        "host-a",
    )


# ----------------------------------------------------------- how often, and what
def test_with_max_reads_1_a_grant_releases_once_and_the_default_is_unlimited(stored):
    # Arrange
    engine, _channel, _clock, grant = _approved_for(stored, CALLER, max_reads=1)
    first = engine.read("tmp-token", CALLER)
    # Act
    second = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert (first, second, GrantSettings("d", "s", "r").max_reads) == (
        SECRET,
        f"no approved grant for 'tmp-token.gpg': grant {grant.id} is expired "
        "(read limit reached)",
        0,
    )


def test_a_secret_swapped_after_the_request_is_not_released(stored):
    # Arrange: K2. The operator approved what was stored when he was asked.
    engine, _channel, _clock, grant = _approved_for(stored, CALLER)
    stored.put("tmp-token.gpg", b"another-dummy-value-planted-later")
    # Act
    text = refusal_text(engine.read, "tmp-token", CALLER)
    (closed,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert (text, closed.state, closed.close_reason) == (
        f"grant {grant.id} is void: 'tmp-token.gpg' changed after it was "
        "requested; ask again",
        "revoked",
        "the stored secret changed after the request",
    )


def test_a_release_leaves_no_plaintext_file_behind(stored):
    # Arrange: H3. TMPDIR of this test is the fixture's own directory.
    engine, _channel, _clock, _grant = _approved_for(stored, CALLER)
    before = sorted(p.name for p in stored.tmpdir.rglob("*"))
    # Act
    engine.read("tmp-token", CALLER)
    after = sorted(p.name for p in stored.tmpdir.rglob("*"))
    # Assert
    assert (before, after) == ([], [])


def test_decryption_stops_at_the_size_limit(stored):
    # Arrange: H3. A ciphertext that opens to more than the caller allows.
    path = stored.store / "tmp-token.gpg"
    # Act
    text = refusal_text(decrypt_bytes, path, 5)
    whole = decrypt_bytes(path, len(SECRET))
    # Assert
    assert (text, whole) == ("decryption exceeds 5 bytes; refusing", SECRET)


# ------------------------------------------------------------- open questions
def test_by_default_one_question_is_open_keeper_wide(stored):
    # Arrange: M1. host-a holds the single slot; host-b must wait.
    stored.put("tmp-other.gpg")
    channel = FakeChannel()
    engine = stored.engine(channel, max_pending=1, max_pending_per_client=1)
    engine.request("tmp-token", REASON, "30m", HOST_A)
    # Act
    text = refusal_text(engine.request, "tmp-other", REASON, "30m", HOST_B)
    # Assert
    assert (text, len(channel.asked), GrantSettings("d", "s", "r").max_pending) == (
        "request refused: 1 requests are already waiting for the operator",
        1,
        1,
    )


def test_one_client_cannot_fill_every_slot(stored):
    # Arrange: M1. Three slots keeper-wide, one per client.
    stored.put("tmp-other.gpg")
    stored.put("tmp-third.gpg")
    channel = FakeChannel()
    engine = stored.engine(channel, max_pending=3, max_pending_per_client=1)
    engine.request("tmp-token", REASON, "30m", HOST_A)
    # Act
    text = refusal_text(engine.request, "tmp-other", REASON, "30m", HOST_A)
    other = engine.request("tmp-third", REASON, "30m", HOST_B)
    # Assert
    assert (text, other.state) == (
        "request refused: this caller already has 1 request(s) waiting",
        "pending",
    )


def test_the_hourly_limit_counts_per_client(stored):
    # Arrange: M1.
    engine = stored.engine(FakeChannel(), FakeClock(), max_requests_per_hour=1)
    engine.revoke(engine.request("tmp-token", REASON, "30m", HOST_A).id, HOST_A)
    # Act
    text = refusal_text(engine.request, "tmp-token", REASON, "30m", HOST_A)
    other = engine.request("tmp-token", REASON, "30m", HOST_B)
    # Assert
    assert (text, other.state) == (
        "request refused: rate limit: 1 requests per hour",
        "pending",
    )


# ------------------------------------------------ the authenticator's daily cap
def _wrong_codes(store: TotpStore, clock: FakeClock, n: int) -> list:
    """``n`` wrong codes, spaced so the ten-minute lock never triggers."""
    out = []
    for _ in range(n):
        clock.advance(200)
        out.append(store.verify("000000", clock.now))
    return out


def test_ten_wrong_codes_in_a_day_lock_the_authenticator_for_good(ge):
    # Arrange: H2.
    clock = FakeClock()
    store = enroll(ge, clock)
    verdicts = _wrong_codes(store, clock, MAX_FAILURES_PER_DAY)
    clock.advance(3 * 86400)
    # Act
    much_later = store.verify(app_code(clock), clock.now)
    # Assert
    assert (
        [bool(v.alert) for v in verdicts],
        store.state(),
        much_later.ok,
        much_later.counts,
    ) == ([False] * 9 + [True], "locked", False, False)


def test_the_operator_unlocks_it_on_the_keeper(ge):
    # Arrange
    clock = FakeClock()
    store = enroll(ge, clock)
    _wrong_codes(store, clock, MAX_FAILURES_PER_DAY)
    # Act
    store.unlock()
    clock.advance(30)
    verdict = store.verify(app_code(clock), clock.now)
    # Assert
    assert (store.state(), verdict) == ("enrolled", Verdict(True))


def test_nine_wrong_codes_spread_over_two_days_do_not_lock(ge):
    # Arrange
    clock = FakeClock()
    store = enroll(ge, clock)
    _wrong_codes(store, clock, 5)
    clock.advance(86400)
    _wrong_codes(store, clock, 4)
    # Act
    verdict = store.verify(app_code(clock), clock.now)
    # Assert
    assert (store.state(), verdict.ok) == ("enrolled", True)


def test_the_operator_is_told_when_guessing_locks_the_authenticator(stored):
    # Arrange: H2, through the keeper. Nine wrong codes are already on record.
    stored.put("tmp-other.gpg")
    channel, clock = FakeChannel(), FakeClock()
    store = enroll(stored, clock)
    _wrong_codes(store, clock, MAX_FAILURES_PER_DAY - 1)
    clock.advance(700)
    engine = stored.engine(channel, clock, factors=("code", "totp"))
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, f"OK {show_code(ask.code)} 000000")
    # Act
    engine.poll(force=True)
    refused = refusal_text(engine.request, "tmp-other", REASON, "30m", CALLER)
    # Assert
    assert (
        len(channel.alerts),
        channel.alerts[0].startswith("10 wrong authenticator codes in 24 hours"),
        "factor-locked" in events(engine),
        "approval factor 'totp' is not ready" in refused,
    ) == (1, True, True, True)


def test_a_failed_alert_does_not_stop_the_keeper(stored):
    # Arrange
    class Deaf(FakeChannel):
        def alert(self, text: str) -> None:
            raise SecretError("dummy mail is down")

    channel, clock = Deaf(), FakeClock()
    store = enroll(stored, clock)
    _wrong_codes(store, clock, MAX_FAILURES_PER_DAY - 1)
    clock.advance(700)
    engine = stored.engine(channel, clock, factors=("code", "totp"))
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, f"OK {show_code(ask.code)} 000000")
    # Act
    engine.poll(force=True)
    # Assert
    assert events(engine)[-3:] == ["factor-locked", "alert-failed", "reply-ignored"]
