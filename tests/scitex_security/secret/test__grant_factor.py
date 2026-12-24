"""scitex_security.secret._grant_factor: approval factors (the mailed code,
the authenticator code) and how the keeper applies them.

RFC 4226 / RFC 6238 test vectors, a real state directory, real gpg for the
release at the end, a fake approval channel and an injected clock; no
mocks; dummy secrets only. A test that checks several facts of ONE outcome
compares them as one tuple.
"""

from __future__ import annotations

import os

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    OTHER_AGENT,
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
    two_factor,
)

from scitex_security.secret._grant_factor import (
    TotpStore,
    Verdict,
    hotp,
    load_factors,
    parse_decision,
    totp,
)
from scitex_security.secret._grant_model import show_code

REASON = "rotate the dummy record"


class AlwaysYes:
    name = "yes"

    def unready(self) -> str:
        return ""

    def verify(self, grant, proof, now) -> Verdict:
        return Verdict(True)


def make_yes(settings) -> AlwaysYes:
    return AlwaysYes()


def not_a_factor(settings) -> object:
    return object()


def ok(ask, clock, key: bytes = RFC_KEY) -> str:
    return f"OK {show_code(ask.code)} {app_code(clock, key)}"


# ------------------------------------------------------------ RFC test vectors
def test_hotp_matches_the_rfc_4226_vectors():
    # Arrange
    want = ["755224", "287082", "359152", "969429", "338314"]
    # Act
    got = [hotp(RFC_KEY, counter) for counter in range(5)]
    # Assert
    assert got == want


@pytest.mark.parametrize(
    "at, want",
    [
        (59, "287082"),
        (1111111109, "081804"),
        (1111111111, "050471"),
        (1234567890, "005924"),
        (2000000000, "279037"),
        (20000000000, "353130"),
    ],
)
def test_totp_matches_the_rfc_6238_sha1_vectors(at, want):
    # Arrange
    key = RFC_KEY
    # Act
    got = totp(key, at)
    # Assert
    assert got == want


# ------------------------------------------------------------------ enrolment
def test_enrolment_is_unusable_until_one_code_confirms_it(ge):
    # Arrange
    store = TotpStore(ge.state)
    before = store.state()
    uri = store.enroll(secret=RFC_KEY, issuer="dummy", account="op")
    unconfirmed = store.state()
    wrong = refusal_text(store.confirm, "000000", 59.0)
    # Act
    store.confirm("287082", 59.0)
    # Assert
    assert (before, unconfirmed, wrong, store.state(), uri) == (
        "absent",
        "unconfirmed",
        "not confirmed: wrong or expired authenticator code",
        "enrolled",
        "otpauth://totp/dummy%3Aop?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        "&issuer=dummy&algorithm=SHA1&digits=6&period=30",
    )


def test_the_secret_file_is_private_and_a_second_enrolment_needs_replace(ge):
    # Arrange
    store = TotpStore(ge.state)
    store.enroll(secret=RFC_KEY)
    # Act
    again = refusal_text(store.enroll)
    store.enroll(replace=True)
    # Assert
    assert (again, oct(store.path.stat().st_mode & 0o777), store.state()) == (
        "an authenticator is already enrolled",
        "0o600",
        "unconfirmed",
    )


def test_a_generated_secret_is_160_random_bits(ge):
    # Arrange
    store = TotpStore(ge.state)
    # Act
    first = store.enroll()
    second = store.enroll(replace=True)
    length = len(first.split("secret=")[1].split("&")[0])
    # Assert
    assert (length, first != second) == (32, True)


# --------------------------------------------------------------- verification
def test_a_code_is_accepted_once(ge):
    # Arrange
    clock = FakeClock()
    store = enroll(ge, clock)
    code = app_code(clock)
    # Act
    first = store.verify(code, clock.now)
    second = store.verify(code, clock.now)
    # Assert
    assert (first, second) == (
        Verdict(True),
        Verdict(False, "authenticator code was already used"),
    )


def test_an_older_step_is_refused_once_a_newer_one_was_accepted(ge):
    # Arrange
    clock = FakeClock()
    store = enroll(ge, clock)
    older = app_code(clock)
    clock.advance(60)
    store.verify(app_code(clock), clock.now)
    # Act
    late = store.verify(older, clock.now)
    # Assert
    assert late == Verdict(False, "authenticator code was already used")


@pytest.mark.parametrize(
    "typed_ago, accepted",
    [(0, True), (240, True), (300, True), (331, False), (-30, True), (-61, False)],
)
def test_the_window_is_five_minutes_back_and_one_step_ahead(ge, typed_ago, accepted):
    # Arrange
    clock = FakeClock(1_800_000_000.0)  # a step boundary
    store = enroll(ge, clock)
    clock.advance(600)
    code = totp(RFC_KEY, clock.now - typed_ago)
    # Act
    verdict = store.verify(code, clock.now)
    # Assert
    assert verdict.ok is accepted


def test_max_age_of_one_step_gives_the_strict_window(ge):
    # Arrange
    clock = FakeClock(1_800_000_000.0)
    enroll(ge, clock)
    strict = TotpStore(ge.state, max_age_s=30)
    clock.advance(600)
    # Act
    got = (
        strict.verify(totp(RFC_KEY, clock.now - 60), clock.now).ok,
        strict.verify(totp(RFC_KEY, clock.now - 30), clock.now).ok,
    )
    # Assert
    assert got == (False, True)


@pytest.mark.parametrize("typed", ["", "12345", "1234567", "abcdef", "28708Z"])
def test_anything_that_is_not_six_digits_is_wrong(ge, typed):
    # Arrange
    clock = FakeClock()
    store = enroll(ge, clock)
    # Act
    verdict = store.verify(typed, clock.now)
    # Assert
    assert verdict == Verdict(False, "wrong or expired authenticator code")


def test_five_wrong_codes_lock_it_and_ten_minutes_unlock_it(ge):
    # Arrange
    clock = FakeClock()
    store = enroll(ge, clock)
    for _ in range(5):
        store.verify("000000", clock.now)
    # Act
    locked = store.verify(app_code(clock), clock.now)
    clock.advance(601)
    later = store.verify(app_code(clock), clock.now)
    # Assert
    assert (locked.ok, locked.counts, "locked" in locked.reason, later) == (
        False,
        False,
        True,
        Verdict(True),
    )


def test_without_an_enrolment_nothing_verifies(ge):
    # Arrange
    store = TotpStore(ge.state)
    # Act
    verdict = store.verify("287082", 59.0)
    # Assert
    assert verdict == Verdict(False, "no authenticator is enrolled", counts=False)


# -------------------------------------------------------------------- loading
def test_mail_plus_authenticator_is_the_default(ge):
    # Arrange
    from scitex_security.secret._grant_model import GrantSettings

    settings = GrantSettings.load({}, {"HOME": str(ge.home)})
    # Act
    names = [f.name for f in load_factors(settings)]
    # Assert
    assert (settings.factors, names) == (("code", "totp"), ["code", "totp"])


def test_another_factor_plugs_in_by_module_and_factory(ge):
    # Arrange
    settings = ge.engine(factors=("code", "test__grant_factor:make_yes")).settings
    # Act
    names = [f.name for f in load_factors(settings)]
    # Assert
    assert names == ["code", "yes"]


@pytest.mark.parametrize(
    "factors, start",
    [
        ((), "secret_grants.factors is empty"),
        (("totp",), "secret_grants.factors must include 'code'"),
        (("code", "smoke"), "cannot load approval factor 'smoke'"),
        (("code", "test__grant_factor:nope"), "cannot load approval factor"),
        (("code", "test__grant_factor:not_a_factor"), "approval factor 'test__grant"),
    ],
)
def test_a_factor_list_that_cannot_work_is_refused(ge, factors, start):
    # Arrange
    names = factors
    # Act
    message = refusal_text(ge.engine, factors=names)
    # Assert
    assert message.startswith(start)


# ---------------------------------------------------------- reading the answer
@pytest.mark.parametrize(
    "text, want",
    [
        ("OK ABCD-EFGH 123456", ("approve", "ABCDEFGH", "123456")),
        ("ok abcd efgh 123 456", ("approve", "abcdefgh", "123456")),
        ("OK ABCDEFGH, 123456 thanks", ("approve", "ABCDEFGH", "123456")),
        ("OK 2345-6789 123456", ("approve", "23456789", "123456")),
        ("OK ABCD-EFGH", ("approve", "ABCDEFGH", "")),
        ("OK ABCD-EFGH 12345", ("approve", "ABCDEFGH", "")),
        ("OK ABCD-EFGH 1234567", ("approve", "ABCDEFGH", "")),
        ("OK 123456", ("approve", "", "123456")),
        ("NO 123456", ("deny", "", "")),
        ("123456 OK ABCD-EFGH", ("", "", "")),
    ],
)
def test_the_authenticator_code_is_the_six_digits_after_the_code(text, want):
    # Arrange
    reply = text
    # Act
    got = parse_decision(reply)
    # Assert
    assert got == want


# ------------------------------------------------------- the keeper, two factors
def test_a_request_is_refused_until_the_authenticator_is_enrolled(stored):
    # Arrange
    channel = FakeChannel()
    engine = stored.engine(channel, factors=("code", "totp"))
    # Act
    message = refusal_text(engine.request, "tmp-token", REASON, "30m", CALLER)
    # Assert
    assert (message, channel.asked, events(engine)) == (
        "request refused: approval factor 'totp' is not ready: no authenticator "
        "is enrolled (on the keeper: secret enroll-totp)",
        [],
        ["request-refused"],
    )


def test_the_question_says_to_add_the_authenticator_code(two_factor):
    # Arrange
    stxn = pytest.importorskip("scitex_notification")
    from scitex_security.secret._grant_channel import notice_data

    _env, engine, channel, _clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    # Act
    _subject, body = stxn.render_template("notice", notice_data(ask))
    # Assert
    assert (
        ask.factors,
        f'A) approve: reply "OK {show_code(ask.code)} 000000" (first line; '
        "000000 = the code your authenticator app shows now)" in body,
    ) == (("code", "totp"), True)


def test_code_and_authenticator_together_approve_and_release(two_factor):
    # Arrange
    _env, engine, channel, clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    channel.deliver(channel.asked[0].event_id, ok(channel.asked[0], clock))
    # Act
    (grant,) = engine.poll(force=True)
    data = engine.read("tmp-token", CALLER)
    approved = engine.state.read_audit()[-2]
    # Assert
    assert (grant.state, data, approved["event"], approved["factors"]) == (
        "approved",
        SECRET,
        "approved",
        ["code", "totp"],
    )


def test_the_mailed_code_alone_no_longer_approves(two_factor):
    # Arrange: what an agent that can read and forge the operator's mail has.
    _env, engine, channel, _clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, f"OK {show_code(ask.code)}")
    # Act
    settled = engine.poll(force=True)
    last = engine.state.read_audit()[-1]
    # Assert
    assert (settled, engine.status(CALLER)[0].state, last["reason"]) == (
        [],
        "pending",
        "totp: wrong or expired authenticator code",
    )


def test_three_guessed_authenticator_codes_close_the_grant(two_factor):
    # Arrange
    _env, engine, channel, clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    for guess in ("000000", "111111", "222222"):
        channel.deliver(ask.event_id, f"OK {show_code(ask.code)} {guess}")
    channel.deliver(ask.event_id, ok(ask, clock))
    # Act
    engine.poll(force=True)
    (grant,) = engine.status(CALLER, include_closed=True)
    # Assert
    assert (grant.state, grant.close_reason) == ("denied", "too many wrong codes")


def test_an_authenticator_code_seen_in_one_answer_cannot_approve_another(two_factor):
    # Arrange: two requests wait; the operator answers the first; someone who
    # read that answer reuses its authenticator code for the second.
    env, engine, channel, clock = two_factor
    env.put("tmp-other.gpg")
    engine.request("tmp-token", REASON, "30m", CALLER)
    engine.request("tmp-other", REASON, "30m", OTHER_AGENT)
    wanted, other = channel.asked
    channel.deliver(wanted.event_id, ok(wanted, clock))
    channel.deliver(other.event_id, ok(other, clock))
    # Act
    settled = engine.poll(force=True)
    states = {g.name: g.state for g in engine.status()}
    # Assert
    assert (
        [g.name for g in settled],
        states,
        engine.state.read_audit()[-1]["reason"],
    ) == (
        ["tmp-token.gpg"],
        {"tmp-token.gpg": "approved", "tmp-other.gpg": "pending"},
        "totp: authenticator code was already used",
    )


def test_an_authenticator_code_is_used_up_even_when_the_mailed_code_was_wrong(
    two_factor,
):
    # Arrange
    _env, engine, channel, clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    app = app_code(clock)
    channel.deliver(ask.event_id, f"OK AAAA-AAAA {app}")
    engine.poll(force=True)
    channel.deliver(ask.event_id, f"OK {show_code(ask.code)} {app}")
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (settled, engine.state.read_audit()[-1]["reason"]) == (
        [],
        "totp: authenticator code was already used",
    )


@pytest.mark.parametrize("delay, state", [(240, "approved"), (360, "pending")])
def test_an_answer_read_minutes_after_it_was_typed(two_factor, delay, state):
    # Arrange
    _env, engine, channel, clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    channel.deliver(channel.asked[0].event_id, ok(channel.asked[0], clock))
    clock.advance(delay)
    # Act
    engine.poll(force=True)
    # Assert
    assert engine.status(CALLER)[0].state == state


def test_a_locked_authenticator_does_not_count_against_the_grant(two_factor):
    # Arrange
    env, engine, channel, clock = two_factor
    store = TotpStore(env.state)
    for _ in range(5):
        store.verify("000000", clock.now)
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    channel.deliver(ask.event_id, ok(ask, clock))
    # Act
    engine.poll(force=True)
    (grant,) = engine.status(CALLER)
    # Assert
    assert (grant.state, grant.bad_codes) == ("pending", 0)


def test_neither_code_reaches_the_audit_log_or_the_grant_files(two_factor):
    # Arrange
    env, engine, channel, clock = two_factor
    engine.request("tmp-token", REASON, "30m", CALLER)
    ask = channel.asked[0]
    app = app_code(clock)
    channel.deliver(ask.event_id, f"OK {show_code(ask.code)} {app}")
    engine.poll(force=True)
    # Act
    written = b"".join(
        p.read_bytes()
        for p in env.state.rglob("*")
        if p.is_file() and p.name != "totp.json"
    ).decode()
    # Assert
    assert (
        app in written,
        ask.code in written,
        os.path.exists(env.state / "totp.json"),
    ) == (
        False,
        False,
        True,
    )


@pytest.mark.parametrize(
    "typed",
    [
        "「OK ABCD-EFGH 123456」",
        "ＯＫ　ＡＢＣＤ－ＥＦＧＨ　１２３４５６",
        "『ＯＫ ＡＢＣＤーＥＦＧＨ １２３ ４５６』",
        "OK ABCD–EFGH 123456",
    ],
)
def test_an_answer_typed_on_a_japanese_keyboard_reads_the_same(typed):
    # Arrange
    reply = typed + "\nよろしく"
    # Act
    got = parse_decision(reply)
    # Assert
    assert got == ("approve", "ABCDEFGH", "123456")
