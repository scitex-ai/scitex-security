"""Approving with the authenticator's six digits alone: the reply's thread
binds the answer to one grant (``binds_replies``, ``Grant.question_ref``).

Two layers: the engine with a channel that binds replies the way the mail
channel does (an object through the public channel interface), and the real
mail channel against the local SMTP/IMAP servers of _grant_mail_servers.py.
Real gpg, real state directory, injected clock; no mocks; dummy values only.
A test that checks several facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import time

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    OTHER_AGENT,
    SECRET,
    FakeChannel,
    FakeClock,
    app_code,
    enroll,
    ge,
    stored,
)
from _grant_mail_servers import USER
from test__grant_mail import OPERATOR, Mail

from scitex_security.secret._grant_channel import Ask, Reply
from scitex_security.secret._grant_factor import parse_decision
from scitex_security.secret._grant_mail import compose
from scitex_security.secret._grant_model import show_code

REASON = "rotate the dummy record"


class ThreadChannel(FakeChannel):
    """Binds replies by thread, as the mail channel does: ``ask`` returns
    the question's reference, a delivered reply names one."""

    binds_replies = True

    def ask(self, ask: Ask) -> str:
        super().ask(ask)
        return f"<q-{len(self.asked)}@keeper.invalid>"

    def thread_reply(self, event_id, text, thread, verified=True) -> Reply:
        self._n += 1
        reply = Reply(event_id, f"reply-{self._n}", verified, text, thread)
        self.inbox.append(reply)
        return reply


@pytest.fixture
def bound(stored):
    """(engine, channel, clock): code + authenticator, a binding channel."""
    channel, clock = ThreadChannel(), FakeClock()
    enroll(stored, clock)
    engine = stored.engine(channel, clock, factors=("code", "totp"))
    return engine, channel, clock


def _state(engine, grant_id):
    return next(g for g in engine.status(include_closed=True) if g.id == grant_id)


# ------------------------------------------------------------- first lines
@pytest.mark.parametrize(
    "line",
    [
        "123456",
        "  123456  ",
        "１２３４５６",
        "123 456",
        "OK 123456",
        "ok 123456",
        "ok123456",
        "ＯＫ１２３４５６",
        "はい 123456",
        "はい、123456",
        "「123456」",
    ],
)
def test_the_six_digits_alone_or_after_ok_or_hai_approve(line):
    # Arrange
    text = line + "\n\n> 承認するなら、認証アプリの 6 桁だけを返信してください。"
    # Act
    got = parse_decision(text)
    # Assert
    assert got == ("approve", "", "123456")


@pytest.mark.parametrize(
    "line", ["NO", "no", "No.", "ＮＯ", "いいえ", "拒否", "拒否します", "DENY"]
)
def test_no_iie_and_kyohi_refuse(line):
    # Arrange
    text = line + "\n> 123456"
    # Act
    got = parse_decision(text)
    # Assert
    assert got == ("deny", "", "")


@pytest.mark.parametrize(
    "line", ["NOTE 123456", "OKAY 123456", "1234567", "12345", "2026年12月22日"]
)
def test_other_first_lines_decide_nothing(line):
    # Arrange
    text = line
    # Act
    got = parse_decision(text)
    # Assert
    assert got == ("", "", "")


# ------------------------------------------------------- engine, bound reply
def test_the_question_reference_is_kept_on_the_grant(bound):
    # Arrange
    engine, _channel, _clock = bound
    # Act
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    # Assert
    assert _state(engine, grant.id).question_ref == "<q-1@keeper.invalid>"


def test_a_verified_threaded_reply_with_the_six_digits_approves(bound):
    # Arrange
    engine, channel, clock = bound
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    channel.thread_reply(grant.event_id, app_code(clock), "<q-1@keeper.invalid>")
    # Act
    (settled,) = engine.poll(force=True)
    data = engine.read("tmp-token", CALLER)
    # Assert
    assert (settled.state, data) == ("approved", SECRET)


def test_a_reply_threaded_to_another_grants_question_is_refused(bound):
    # Arrange: two open questions; the answer names the second one's thread
    # but arrives for the first.
    engine, channel, clock = bound
    first = engine.request("tmp-token", REASON, "30m", CALLER)
    engine.request("tmp-token", REASON, "30m", OTHER_AGENT)
    channel.thread_reply(first.event_id, app_code(clock), "<q-2@keeper.invalid>")
    # Act
    settled = engine.poll(force=True)
    grant = _state(engine, first.id)
    # Assert
    assert (settled, grant.state, grant.bad_codes) == ([], "pending", 1)


def test_an_unverified_reply_with_the_right_thread_is_ignored(bound):
    # Arrange
    engine, channel, clock = bound
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    channel.thread_reply(
        grant.event_id, app_code(clock), "<q-1@keeper.invalid>", verified=False
    )
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (settled, _state(engine, grant.id).state) == ([], "pending")


def test_the_typed_code_still_approves_without_a_thread(bound):
    # Arrange
    engine, channel, clock = bound
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    code = show_code(channel.asked[0].code)
    channel.deliver(grant.event_id, f"OK {code} {app_code(clock)}")
    # Act
    (settled,) = engine.poll(force=True)
    # Assert
    assert settled.state == "approved"


def test_a_wrong_typed_code_is_refused_even_in_the_right_thread(bound):
    # Arrange
    engine, channel, clock = bound
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    channel.thread_reply(
        grant.event_id, f"OK AAAA-AAAA {app_code(clock)}", "<q-1@keeper.invalid>"
    )
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (settled, _state(engine, grant.id).bad_codes) == ([], 1)


@pytest.mark.parametrize("text", ["OK", "OK 000000", "はい"])
def test_the_thread_never_approves_without_a_valid_authenticator_code(bound, text):
    # Arrange
    engine, channel, _clock = bound
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    channel.thread_reply(grant.event_id, text, "<q-1@keeper.invalid>")
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (settled, _state(engine, grant.id).state) == ([], "pending")


def test_a_used_authenticator_code_cannot_approve_a_second_grant(bound):
    # Arrange
    engine, channel, clock = bound
    first = engine.request("tmp-token", REASON, "30m", CALLER)
    second = engine.request("tmp-token", REASON, "30m", OTHER_AGENT)
    digits = app_code(clock)
    channel.thread_reply(first.event_id, digits, "<q-1@keeper.invalid>")
    channel.thread_reply(second.event_id, digits, "<q-2@keeper.invalid>")
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (
        [g.id for g in settled],
        _state(engine, first.id).state,
        _state(engine, second.id).state,
    ) == ([first.id], "approved", "pending")


def test_a_channel_that_does_not_bind_still_needs_the_typed_code(stored):
    # Arrange: a reply that names a thread, on a channel without
    # binds_replies (the command channel, plug-ins): the thread counts for
    # nothing.
    channel, clock = FakeChannel(), FakeClock()
    enroll(stored, clock)
    engine = stored.engine(channel, clock, factors=("code", "totp"))
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    channel.inbox.append(Reply(grant.event_id, "r-1", True, app_code(clock), "<x>"))
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (settled, _state(engine, grant.id).question_ref) == ([], "")


# --------------------------------------------------------------- mail channel
def _mail_engine(stored, **options):
    box = Mail(stored.root / "mail", **options)
    clock = FakeClock(time.time())  # the channel dates questions by wall clock
    enroll(stored, clock)
    engine = stored.engine(box.channel(), clock, factors=("code", "totp"))
    return box, clock, engine


@pytest.mark.parametrize(
    "shape",
    [
        {"In_Reply_To": "{mid}"},
        {"In_Reply_To": "<other@example.invalid>", "References": "<a@b> {mid}"},
    ],
)
def test_by_mail_the_six_digits_in_a_threaded_reply_approve(stored, shape):
    # Arrange
    box, clock, engine = _mail_engine(stored)
    engine.request("tmp-token", REASON, "30m", CALLER)
    mid = str(box.question()["Message-ID"])
    threading = {k: v.format(mid=mid) for k, v in shape.items()}
    box.answer(f"{app_code(clock)}\n\n> quoted question", **threading)
    # Act
    (grant,) = engine.poll(force=True)
    data = engine.read("tmp-token", CALLER)
    box.post.stop()
    # Assert
    assert (grant.state, grant.question_ref, data) == ("approved", mid, SECRET)


def test_by_mail_a_reply_to_one_question_does_not_answer_the_other(stored):
    # Arrange
    box, clock, engine = _mail_engine(stored)
    first = engine.request("tmp-token", REASON, "30m", CALLER)
    second = engine.request("tmp-token", REASON, "30m", OTHER_AGENT)
    box.answer(app_code(clock), question=box.question(1))
    # Act
    settled = engine.poll(force=True)
    box.post.stop()
    # Assert
    assert (
        [g.id for g in settled],
        _state(engine, first.id).state,
        _state(engine, second.id).state,
    ) == ([second.id], "pending", "approved")


def test_by_mail_an_unverified_threaded_reply_approves_nothing(stored):
    # Arrange
    box, clock, engine = _mail_engine(stored)
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    box.answer(app_code(clock), From="someone-else@example.invalid")
    # Act
    settled = engine.poll(force=True)
    box.post.stop()
    # Assert
    assert (settled, _state(engine, grant.id).state) == ([], "pending")


def test_by_mail_the_question_id_is_random_and_not_make_msgid(stored):
    # Arrange
    box, _clock, engine = _mail_engine(stored)
    engine.request("tmp-token", REASON, "30m", CALLER)
    engine.request("tmp-token", REASON, "30m", OTHER_AGENT)
    # Act
    ids = [str(box.question(i)["Message-ID"]) for i in (0, 1)]
    box.post.stop()
    # Assert
    assert (
        ids[0] != ids[1],
        all(
            i.startswith("<keeper.") and i.endswith("@" + USER.split("@")[1] + ">")
            for i in ids
        ),
        all(len(i) > 40 for i in ids),
    ) == (True, True, True)


# ------------------------------------------------------------ the question
ASK = Ask(
    grant_id="g-20260101000000-0a0b0c0d",
    event_id="secret-grant:g-20260101000000-0a0b0c0d",
    name="tmp-token.gpg",
    agent="agent-a",
    host="dummy-host",
    reason="rotate the dummy record",
    ttl_s=1800,
    code="399SQJ9E",
    answer_within_s=3600,
    factors=("code", "totp"),
)


def test_the_mailed_question_is_short_and_japanese_by_default(stored):
    # Arrange
    box = Mail(stored.root / "mail")
    channel = box.channel()
    # Act
    channel.ask(ASK)
    q = box.question()
    box.post.stop()
    # Assert
    assert (str(q["From"]), str(q["To"]), str(q["Subject"]), q.get_content()) == (
        USER,
        OPERATOR,
        "[SciTeX keeper] 鍵の承認：agent-aへ30分（tmp-token）",
        "貸し出し: 次の鍵を貸してよいですか？\n\n"
        "- だれに\n    agent-a (dummy-host)\n"
        "- どの鍵\n    tmp-token\n"
        "- いつまで\n    承認から 30分\n"
        "- 依頼した AI の説明\n    「rotate the dummy record」\n\n"
        "【承認】認証アプリの keeper 用の 6 桁だけを返信\n"
        "【拒否】NO と返信（心当たりがないときも）\n\n"
        "1時間以内に返信がなければ、貸しません。\n"
        "（照合コード: 399S-QJ9E — 入力不要）\n",
    )


@pytest.mark.parametrize("language", ["ja", "en"])
@pytest.mark.parametrize(
    "use, releasable",
    [("", True), ("HTTPS to https://a.example only: GET /x", False)],
)
def test_the_question_is_short(language, use, releasable):
    # Arrange
    from dataclasses import replace

    ask = replace(ASK, use=use, releasable=releasable)
    # Act
    title, body = compose(ask, language)
    lines = [line for line in body.splitlines() if line]
    # Assert
    assert (
        len(lines) <= {"ja": 15, "en": 6}[language],
        "agent-a" in title and "tmp-token" in title,
        lines[-1].endswith(("入力不要）", "no need to type it)")),
        "399S-QJ9E" in lines[-1],
    ) == (True, True, True, True)


def test_the_english_question_names_the_six_digits_and_the_refusal():
    # Arrange
    ask = ASK
    # Act
    title, body = compose(ask, "en")
    # Assert
    assert (title, body.splitlines()) == (
        "approve? tmp-token → agent-a (30m)",
        [
            "RELEASE: agent-a (dummy-host) asks to receive secret 'tmp-token' for 30m.",
            'Agent\'s words: "rotate the dummy record"',
            "To approve, reply with just the 6 digits from your authenticator "
            "app. To refuse, reply NO (unanswered, it lapses after 1h).",
            "(match code: 399S-QJ9E — no need to type it)",
        ],
    )
