"""scitex_security.secret._grant_reject: a verified answer that did not count
is explained to the operator at once, in his thread, in Japanese, once per
five minutes per grant, never echoing his digits; his next six digits in
reply to that notice approve. The agent sees every refusal on the grant,
also after a revoke.

Two layers: the engine with a channel object that binds replies and records
notices (through the public channel interface), and the real mail channel
against the local SMTP/IMAP servers of _grant_mail_servers.py. Real gpg,
real state directory, injected clock; no mocks; dummy values only.
"""

from __future__ import annotations

import time

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    SECRET,
    FakeClock,
    app_code,
    enroll,
    ge,
    stored,
)
from test__grant_mail import Mail
from test__grant_settle import ThreadChannel

from scitex_security.secret._grant_model import ANSWER_GRACE_S
from scitex_security.secret._grant_reject import REJECT_EVERY_S, compose, kinds

REASON = "rotate the dummy record"


class NoticeChannel(ThreadChannel):
    """Binds replies by thread and records the keeper's notices."""

    language = "ja"

    def __init__(self):
        super().__init__()
        self.notices: list = []

    def reject(self, grant, reply, text) -> str:
        self.notices.append((grant.id, reply.reply_id, text))
        return f"<n-{len(self.notices)}@keeper.invalid>"


def _wrong(digits: str) -> str:
    return f"{(int(digits) + 1) % 1_000_000:06d}"


@pytest.fixture
def told(stored):
    channel, clock = NoticeChannel(), FakeClock()
    enroll(stored, clock)
    engine = stored.engine(channel, clock, factors=("code", "totp"))
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    return engine, channel, clock, grant


def _grant(engine, grant_id):
    return next(g for g in engine.status(include_closed=True) if g.id == grant_id)


# ----------------------------------------------------------------- engine
def test_a_wrong_authenticator_code_is_explained_once_in_japanese(told):
    # Arrange
    engine, channel, clock, grant = told
    wrong = _wrong(app_code(clock))
    channel.thread_reply(grant.event_id, wrong, "<q-1@keeper.invalid>")
    # Act
    engine.poll(force=True)
    (gid, _reply, text) = channel.notices[0]
    # Assert
    assert (
        len(channel.notices),
        gid,
        text.startswith("承認できませんでした：認証アプリの 6 桁が違うか、古すぎます"),
        "新しい 6 桁だけをこのメールに返信してください" in text,
        wrong in text,
    ) == (1, grant.id, True, True, False)


def test_a_second_refusal_within_five_minutes_sends_no_second_notice(told):
    # Arrange
    engine, channel, clock, grant = told
    channel.thread_reply(
        grant.event_id, _wrong(app_code(clock)), "<q-1@keeper.invalid>"
    )
    engine.poll(force=True)
    clock.advance(REJECT_EVERY_S - 10)
    channel.thread_reply(
        grant.event_id, _wrong(app_code(clock)), "<q-1@keeper.invalid>"
    )
    # Act
    engine.poll(force=True)
    refusals = [n for n in _grant(engine, grant.id).notes if n["event"] == "refused"]
    # Assert
    assert (len(channel.notices), len(refusals)) == (1, 2)


def test_after_five_minutes_a_new_refusal_is_explained_again(told):
    # Arrange
    engine, channel, clock, grant = told
    channel.thread_reply(
        grant.event_id, _wrong(app_code(clock)), "<q-1@keeper.invalid>"
    )
    engine.poll(force=True)
    clock.advance(REJECT_EVERY_S + 1)
    channel.thread_reply(grant.event_id, "hello", "<q-1@keeper.invalid>")
    # Act
    engine.poll(force=True)
    # Assert
    assert [t.split("\n")[0] for _g, _r, t in channel.notices][1] == (
        "承認できませんでした：1 行目が 6 桁の数字でも NO でもありません。"
    )


def test_new_six_digits_in_reply_to_the_notice_approve(told):
    # Arrange
    engine, channel, clock, grant = told
    channel.thread_reply(
        grant.event_id, _wrong(app_code(clock)), "<q-1@keeper.invalid>"
    )
    engine.poll(force=True)
    clock.advance(30)
    channel.thread_reply(grant.event_id, app_code(clock), "<n-1@keeper.invalid>")
    # Act
    (settled,) = engine.poll(force=True)
    # Assert
    assert (settled.state, engine.read("tmp-token", CALLER)) == ("approved", SECRET)


def test_a_reply_to_a_notice_of_another_grant_still_does_not_count(told):
    # Arrange
    engine, channel, clock, grant = told
    channel.thread_reply(grant.event_id, app_code(clock), "<n-9@keeper.invalid>")
    # Act
    settled = engine.poll(force=True)
    # Assert
    assert (settled, _grant(engine, grant.id).state) == ([], "pending")


def test_an_unverified_reply_gets_no_notice(told):
    # Arrange
    engine, channel, clock, grant = told
    channel.thread_reply(
        grant.event_id, _wrong(app_code(clock)), "<q-1@keeper.invalid>", verified=False
    )
    # Act
    engine.poll(force=True)
    # Assert
    assert (channel.notices, _grant(engine, grant.id).notes[-1]["event"]) == (
        [],
        "ignored",
    )


def test_an_answer_after_the_request_lapsed_is_explained_as_late(told):
    # Arrange
    engine, channel, clock, grant = told
    clock.advance(3600 + ANSWER_GRACE_S + 1)
    engine.status()  # the request lapses unanswered
    channel.thread_reply(grant.event_id, app_code(clock), "<q-1@keeper.invalid>")
    # Act
    engine.poll(force=True)
    text = channel.notices[0][2]
    # Assert
    assert (
        _grant(engine, grant.id).state,
        "返信が届いたのは期限" in text,
        "この依頼は終わりました" in text,
    ) == ("expired", True, True)


def test_the_refusal_stays_visible_to_the_agent_after_a_revoke(told):
    # Arrange
    engine, channel, clock, grant = told
    channel.thread_reply(
        grant.event_id, _wrong(app_code(clock)), "<q-1@keeper.invalid>"
    )
    engine.poll(force=True)
    engine.revoke(grant.id, CALLER)
    # Act
    view = _grant(engine, grant.id).public(clock.now)
    # Assert
    assert (
        view["state"],
        view["last_refusal"],
        [n["event"] for n in view["notes"]],
    ) == (
        "revoked",
        "totp: wrong or expired authenticator code",
        ["refused", "operator-told", "revoked"],
    )


def test_three_wrong_answers_close_the_grant_and_say_so(told):
    # Arrange
    engine, channel, clock, grant = told
    for _ in range(3):
        channel.thread_reply(
            grant.event_id, "OK AAAA-AAAA 123456", "<q-1@keeper.invalid>"
        )
        engine.poll(force=True)
        clock.advance(REJECT_EVERY_S + 1)
    # Act
    last = channel.notices[-1][2]
    # Assert
    assert (_grant(engine, grant.id).state, "この依頼は閉じました" in last) == (
        "denied",
        True,
    )


# ------------------------------------------------------------------ text
def test_the_exact_japanese_text_names_reason_action_and_deadline(told):
    # Arrange
    engine, _channel, _clock, grant = told
    grant.ask_deadline = 1_800_000_000.0  # 2027-01-15 08:00 UTC
    # Act
    text = compose(grant, ["used"], final=False, language="ja", zone="Asia/Tokyo")
    # Assert
    assert text == (
        "承認できませんでした：認証アプリの 6 桁が既に使われた数字か、それより前の数字です。\n"
        "新しい 6 桁だけをこのメールに返信してください（01/15 17:02 JST まで有効）。"
    )


def test_an_unknown_factor_reason_is_kept_with_six_digit_runs_masked():
    # Arrange
    refused = [("passkey", "device 123456 refused")]
    # Act
    got = kinds(refused)
    # Assert
    assert got == ["plain:device ****** refused"]


# ------------------------------------------------------------ mail channel
def test_by_mail_the_notice_is_threaded_to_his_reply_and_new_digits_approve(stored):
    # Arrange
    box = Mail(stored.root / "mail")
    clock = FakeClock(time.time())
    enroll(stored, clock)
    engine = stored.engine(box.channel(), clock, factors=("code", "totp"))
    grant = engine.request("tmp-token", REASON, "30m", CALLER)
    question = box.question()
    wrong = _wrong(app_code(clock))
    box.answer(wrong, Message_ID="<his-reply@example.invalid>")
    engine.poll(force=True)
    notice = box.question()
    clock.advance(30)
    box.answer(app_code(clock), question=notice, Message_ID="<his-2@example.invalid>")
    # Act
    (settled,) = engine.poll(force=True)
    box.post.stop()
    # Assert
    assert (
        str(notice["In-Reply-To"]),
        str(question["Message-ID"]) in str(notice["References"]),
        str(notice["Subject"]),
        notice.get_content().startswith("承認できませんでした："),
        wrong in notice.get_content(),
        settled.id,
        settled.state,
    ) == (
        "<his-reply@example.invalid>",
        True,
        "Re: " + str(question["Subject"]),
        True,
        False,
        grant.id,
        "approved",
    )
