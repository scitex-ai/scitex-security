"""scitex_security.secret._grant_engine: request, approve, release, expire, revoke.

Real gpg (a throwaway keeper keyring and restricted store, see
_grant_fixtures.py), a fake approval channel passed through the engine's
public ``channel`` parameter, and an injected clock; no mocks; dummy
secrets only. A test that checks several facts of ONE outcome compares
them as one tuple.
"""

from __future__ import annotations

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    HOST_A,
    HOST_B,
    OTHER_AGENT,
    OTHER_UID,
    SECRET,
    FakeChannel,
    FakeClock,
    approved,
    approved_but_keyless,
    events,
    ge,
    refusal,
    refusal_text,
    stored,
)

from scitex_security.secret._grant_engine import parse_decision
from scitex_security.secret._grant_model import ANSWER_GRACE_S, GrantSettings, show_code

REASON = "rotate the dummy record"


@pytest.mark.parametrize(
    "text, want",
    [
        ("OK ABCD-EFGH", ("approve", "ABCDEFGH")),
        ("ok abcd efgh thanks", ("approve", "abcdefgh")),
        ('"OK: ABCDEFGH"', ("approve", "ABCDEFGH")),
        ("\n\n1 OK ABCD-EFGH\n> quoted", ("approve", "ABCDEFGH")),
        ("OK", ("approve", "")),
        ("NO", ("deny", "")),
        ("deny please", ("deny", "")),
        ("1 B", ("deny", "")),
        ("sure, go ahead\nOK ABCD-EFGH", ("", "")),
        ("> OK ABCD-EFGH", ("", "")),
        ("OKAY ABCD-EFGH", ("", "")),
        ("", ("", "")),
    ],
)
def test_only_the_first_line_of_a_reply_decides(text, want):
    # Arrange
    reply = text
    # Act
    got = parse_decision(reply)[:2]
    # Assert
    assert got == want


def test_request_opens_a_pending_grant_and_asks_with_a_one_time_code(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    # Act
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    # Assert
    assert (
        grant.state,
        grant.name,
        grant.ttl_s,
        grant.expires_at,
        ask.event_id == grant.event_id,
        ask.reason,
        grant.code_matches(ask.code),
        ask.code in str(grant.public(0)),
        events(engine),
    ) == (
        "pending",
        "tmp-token.gpg",
        1800,
        None,
        True,
        REASON,
        True,
        False,
        ["requested", "asked"],
    )


def test_the_code_is_never_written_to_the_state_directory(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    code = channel.asked[0].code
    # Act
    written = b"".join(
        p.read_bytes() for p in stored.state.rglob("*") if p.is_file()
    ).decode()
    # Assert
    assert (code in written, show_code(code) in written) == (False, False)


def test_a_pending_grant_releases_nothing(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    engine.request("tmp-token", REASON, "30m", CALLER)
    # Act
    message = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert ("is pending" in message, events(engine)[-1]) == (True, "read-refused")


def test_without_any_grant_nothing_is_released(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    # Act
    message = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert message == "no approved grant for 'tmp-token.gpg': no grant"


def test_a_verified_ok_with_the_code_approves_and_starts_the_clock(stored):
    # Arrange
    channel, clock = FakeChannel(), FakeClock()
    engine = stored.engine(channel, clock)
    engine.request("tmp-token", REASON, "30m", CALLER)
    clock.advance(600)
    channel.approve(channel.asked[0])
    # Act
    (grant,) = engine.poll(force=True)
    # Assert
    assert (
        grant.state,
        grant.approved_at,
        grant.expires_at,
        events(engine)[-1],
    ) == ("approved", clock.now, clock.now + 1800, "approved")


def test_an_approved_grant_releases_the_exact_bytes_and_audits_it(approved):
    # Arrange
    _env, engine, _channel, _clock, grant = approved
    # Act
    data = engine.read("tmp-token", CALLER)
    last = engine.state.read_audit()[-1]
    # Assert
    assert (data, last["event"], last["grant"], last["reads"], last["by_agent"]) == (
        SECRET,
        "released",
        grant.id,
        1,
        "agent-a",
    )


def test_the_audit_log_never_contains_the_secret(approved):
    # Arrange
    env, engine, _channel, _clock, _grant = approved
    engine.read("tmp-token", CALLER)
    # Act
    log = engine.state.audit_path.read_bytes()
    # Assert
    assert (b"dummy-restricted-value" in log, engine.state.verify_audit() > 3) == (
        False,
        True,
    )


def test_release_stops_when_the_granted_time_is_over(approved):
    # Arrange
    _env, engine, _channel, clock, grant = approved
    clock.advance(1800)
    # Act
    message = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert (message, events(engine)[-2:]) == (
        f"no approved grant for 'tmp-token.gpg': grant {grant.id} is expired "
        "(ttl elapsed)",
        ["expired", "read-refused"],
    )


def test_release_still_works_one_second_before_the_end(approved):
    # Arrange
    _env, engine, _channel, clock, _grant = approved
    clock.advance(1799)
    # Act
    data = engine.read("tmp-token", CALLER)
    # Assert
    assert data == SECRET


def test_another_agent_of_the_same_user_gets_nothing(approved):
    # Arrange
    _env, engine, _channel, _clock, _grant = approved
    # Act
    message = refusal_text(engine.read, "tmp-token", OTHER_AGENT)
    # Assert
    assert message == "no approved grant for 'tmp-token.gpg': no grant"


def test_the_same_agent_name_under_another_unix_user_gets_nothing(approved):
    # Arrange
    _env, engine, _channel, _clock, _grant = approved
    # Act
    message = refusal_text(engine.read, "tmp-token", OTHER_UID)
    # Assert
    assert message == "no approved grant for 'tmp-token.gpg': no grant"


def test_an_unverified_reply_with_the_right_code_approves_nothing(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, f"OK {show_code(ask.code)}", verified=False)
    # Act
    changed = engine.poll(force=True)
    # Assert
    assert (changed, engine.status(CALLER)[0].state, events(engine)[-1]) == (
        [],
        "pending",
        "reply-ignored",
    )


def test_a_reply_to_another_question_cannot_approve_this_grant(stored):
    # Arrange
    stored.put("tmp-other.gpg")
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    engine.request("tmp-other", REASON, "30m", CALLER)
    first, second = channel.asked
    channel.deliver(second.event_id, f"OK {show_code(first.code)}")
    # Act
    engine.poll(force=True)
    # Assert
    assert sorted(g.state for g in engine.status(CALLER)) == ["pending", "pending"]


def test_an_old_approval_cannot_be_replayed_for_a_new_grant(approved):
    # Arrange
    _env, engine, channel, clock, old = approved
    clock.advance(1800)
    new = engine.request("tmp-token", REASON, "30m", CALLER)
    old_reply = channel.inbox[0]
    channel.deliver(new.event_id, old_reply.text)
    # Act
    engine.poll(force=True)
    # Assert
    assert (new.id != old.id, engine.status(CALLER)[0].state) == (True, "pending")


def test_the_same_reply_is_counted_once(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    channel.deliver(channel.asked[0].event_id, "OK AAAA-AAAA")
    # Act
    for _ in range(5):
        engine.poll(force=True)
    # Assert
    assert (engine.status(CALLER)[0].state, engine.status(CALLER)[0].bad_codes) == (
        "pending",
        1,
    )


def test_three_wrong_codes_close_the_grant(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    for wrong in ("AAAA-AAAA", "BBBB-BBBB", "CCCC-CCCC"):
        channel.deliver(ask.event_id, f"OK {wrong}")
    channel.approve(ask)
    # Act
    engine.poll(force=True)
    (grant,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert (grant.state, grant.close_reason) == ("denied", "too many wrong codes")


def test_a_verified_no_denies(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    channel.deliver(channel.asked[0].event_id, "NO")
    # Act
    engine.poll(force=True)
    message = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert "is denied (denied by the operator)" in message


def test_a_code_quoted_below_the_first_line_approves_nothing(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, f"what is this?\n> OK {show_code(ask.code)}")
    # Act
    engine.poll(force=True)
    # Assert
    assert engine.status(CALLER)[0].state == "pending"


def test_an_unanswered_request_lapses(stored):
    # Arrange
    channel, clock = FakeChannel(), FakeClock()
    engine = stored.engine(channel, clock, approval_window_s=600)
    engine.request("tmp-token", REASON, "30m", CALLER)
    clock.advance(600 + ANSWER_GRACE_S)
    engine.poll(force=True)
    channel.approve(channel.asked[0])
    # Act
    engine.poll(force=True)
    (grant,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert (grant.state, grant.close_reason) == ("expired", "not answered in time")


def test_an_answer_read_just_after_the_deadline_still_approves(stored):
    # Arrange: the answer was in the mailbox before the keeper's next read,
    # and the next read is after the deadline (mail delay, poll interval).
    channel, clock = FakeChannel(), FakeClock()
    engine = stored.engine(channel, clock, approval_window_s=600, poll_interval_s=3600)
    engine.request("tmp-token", REASON, "30m", CALLER)
    engine.poll(force=True)  # marks a read now; the next is not due for 1 h
    channel.approve(channel.asked[0])
    clock.advance(600 + ANSWER_GRACE_S)
    # Act: an ordinary (not forced) poll, as the keeper's idle loop makes
    engine.poll()
    (grant,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert (grant.state, grant.expires_at) == ("approved", clock.now + 30 * 60)


def test_a_status_check_alone_does_not_close_a_request_within_the_grace(stored):
    # Arrange
    channel, clock = FakeChannel(), FakeClock()
    engine = stored.engine(channel, clock, approval_window_s=600)
    engine.request("tmp-token", REASON, "30m", CALLER)
    clock.advance(600 + ANSWER_GRACE_S - 1)
    # Act
    (grant,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert grant.state == "pending"


def test_a_pending_request_waits_an_hour_by_default(tmp_path):
    # Arrange
    config = {"secret_grants": {}}
    # Act
    settings = GrantSettings.load(config, environ={"HOME": str(tmp_path)})
    # Assert
    assert (settings.approval_window_s, settings.totp_max_age_s) == (3600, 300)


def test_the_answer_window_is_capped_at_one_day(tmp_path):
    # Arrange
    config = {"secret_grants": {"approval_window": "72h"}}
    # Act
    settings = GrantSettings.load(config, environ={"HOME": str(tmp_path)})
    # Assert
    assert settings.approval_window_s == 24 * 3600


def test_revoke_by_name_closes_an_approved_grant_at_once(approved):
    # Arrange
    _env, engine, _channel, _clock, grant = approved
    # Act
    revoked = engine.revoke("tmp-token", OTHER_AGENT)
    message = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert ([g.id for g in revoked], "is revoked (revoked by agent-b)" in message) == (
        [grant.id],
        True,
    )


def test_revoke_by_id_closes_a_pending_grant_so_a_late_ok_does_nothing(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    engine.revoke(grant.id, CALLER)
    channel.approve(channel.asked[0])
    # Act
    changed = engine.poll(force=True)
    # Assert
    assert (changed, engine.status(CALLER)) == ([], [])


def test_revoke_all_closes_every_live_grant(stored):
    # Arrange
    stored.put("tmp-other.gpg")
    engine = stored.engine(FakeChannel())
    engine.request("tmp-token", REASON, "30m", CALLER)
    engine.request("tmp-other", REASON, "30m", OTHER_AGENT)
    # Act
    revoked = engine.revoke(None, CALLER, everything=True)
    # Assert
    assert (len(revoked), engine.status()) == (2, [])


def test_revoke_dry_run_lists_and_changes_nothing(approved):
    # Arrange
    _env, engine, _channel, _clock, grant = approved
    # Act
    would = engine.revoke("tmp-token", CALLER, dry_run=True)
    # Assert
    assert ([g.id for g in would], engine.read("tmp-token", CALLER)) == (
        [grant.id],
        SECRET,
    )


def test_revoke_needs_a_target_or_all(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    # Act
    exc = refusal(engine.revoke, None, CALLER)
    # Assert
    assert (exc is not None and exc.code) == 2


@pytest.mark.parametrize(
    "name, why",
    [
        ("prod-token", "'prod-token.gpg' is not on the requestable list"),
        ("tmp-forbidden-1", "'tmp-forbidden-1.gpg' is not on the requestable list"),
        ("tmp-missing", "no restricted secret named 'tmp-missing.gpg'"),
    ],
)
def test_request_is_refused_and_audited_for(stored, name, why):
    # Arrange
    stored.put("prod-token.gpg")
    stored.put("tmp-forbidden-1.gpg")
    channel = FakeChannel()
    engine = stored.engine(channel)
    # Act
    message = refusal_text(engine.request, name, REASON, "30m", CALLER)
    # Assert
    assert (message, channel.asked, events(engine)) == (
        f"request refused: {why}",
        [],
        ["request-refused"],
    )


def test_a_ttl_over_the_limit_is_refused(stored):
    # Arrange
    engine = stored.engine(FakeChannel(), max_ttl_s=3600)
    # Act
    message = refusal_text(engine.request, "tmp-token", REASON, "2h", CALLER)
    # Assert
    assert message == "request refused: ttl 2h exceeds the limit 1h"


def test_a_second_request_for_the_same_secret_is_refused_while_one_is_live(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    first = engine.request("tmp-token", REASON, "30m", CALLER)
    # Act
    message = refusal_text(engine.request, "tmp-token", REASON, "30m", CALLER)
    # Assert
    assert message == (
        f"request refused: grant {first.id} for 'tmp-token.gpg' is already pending"
    )


def test_open_questions_per_unix_user_are_capped_across_agent_names(stored):
    # Arrange
    for n in ("a", "b", "c"):
        stored.put(f"tmp-{n}.gpg")
    channel = FakeChannel()
    engine = stored.engine(channel, max_pending=2)
    engine.request("tmp-a", REASON, "30m", CALLER)
    engine.request("tmp-b", REASON, "30m", OTHER_AGENT)
    # Act
    message = refusal_text(engine.request, "tmp-c", REASON, "30m", CALLER)
    # Assert
    assert (message, len(channel.asked)) == (
        "request refused: 2 requests are already waiting for the operator",
        2,
    )


def test_requests_per_hour_are_capped_even_after_revoking(stored):
    # Arrange
    channel, clock = FakeChannel(), FakeClock()
    engine = stored.engine(channel, clock, max_requests_per_hour=2)
    for _ in range(2):
        engine.revoke(engine.request("tmp-token", REASON, "30m", CALLER).id, CALLER)
    # Act
    message = refusal_text(engine.request, "tmp-token", REASON, "30m", CALLER)
    clock.advance(3601)
    later = engine.request("tmp-token", REASON, "30m", CALLER)
    # Assert
    assert (message, later.state) == (
        "request refused: rate limit: 2 requests per hour",
        "pending",
    )


def test_a_channel_that_cannot_ask_closes_the_grant_as_failed(stored):
    # Arrange
    engine = stored.engine(FakeChannel(fail=True))
    # Act
    exc = refusal(engine.request, "tmp-token", REASON, "30m", CALLER)
    (grant,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert (
        "the operator could not be asked" in exc.message,
        exc.notes,
        grant.state,
        events(engine),
    ) == (True, ["  dummy channel is down"], "failed", ["requested", "failed"])


def test_without_a_channel_nothing_can_be_requested(stored):
    # Arrange
    engine = stored.engine(None)
    # Act
    message = refusal_text(engine.request, "tmp-token", REASON, "30m", CALLER)
    # Assert
    assert message == "no approval channel: a grant cannot be requested"


def test_status_shows_only_the_callers_grants_unless_asked_for_all(stored):
    # Arrange
    stored.put("tmp-other.gpg")
    clock = FakeClock()
    engine = stored.engine(FakeChannel(), clock)
    mine = engine.request("tmp-token", REASON, "30m", HOST_A)
    clock.advance(1)
    theirs = engine.request("tmp-other", REASON, "30m", HOST_B)
    # Act
    got = ([g.id for g in engine.status(HOST_A)], [g.id for g in engine.status()])
    # Assert
    assert got == ([mine.id], [mine.id, theirs.id])


def test_a_keeper_without_the_restricted_key_releases_nothing(approved_but_keyless):
    # Arrange
    _env, engine, _channel, _clock, _grant = approved_but_keyless
    # Act
    message = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert (message, events(engine)[-1]) == (
        "the keeper could not decrypt 'tmp-token.gpg' "
        "(it does not hold the restricted key)",
        "read-refused",
    )


def test_one_wrong_code_settles_nothing_and_the_right_one_still_works(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel)
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, "OK AAAA-AAAA")
    # Act
    first = engine.poll(force=True)
    channel.approve(ask)
    second = engine.poll(force=True)
    # Assert
    assert (first, [g.state for g in second], engine.read("tmp-token", CALLER)) == (
        [],
        ["approved"],
        SECRET,
    )
