"""scitex_security.secret._grant_mail_text: notice mode (approve_url).

The question becomes a plain notice with a link to the console page; the
keeper then never opens the mailbox for answers. Real local SMTP/IMAP test
servers (``_grant_mail_servers``); no mocks.
"""

from __future__ import annotations

import re

import pytest
from test__grant_mail import ASK, Mail, words

from scitex_security.secret._grant_channel import Ask, ChannelError
from scitex_security.secret._grant_mail_text import REASON_SHOWN, compose, shown_reason

URL = "https://scitex.example/security/keeper/review/"
TWO_FACTOR = Ask(**{**ASK.__dict__, "factors": ("code", "totp")})


@pytest.fixture
def mail(tmp_path):
    box = Mail(tmp_path)
    yield box
    box.post.stop()


@pytest.mark.parametrize("language", ["ja", "en"])
def test_the_notice_links_to_the_console_and_carries_no_code(language):
    # Arrange
    ask = TWO_FACTOR
    # Act
    _, body = compose(ask, language, approve_url=URL)
    # Assert
    assert (
        URL in body,
        "ABCD" in body,
        "EFGH" in body,
        bool(re.search(r"\bOK\b|6 桁|6 digits", body)),
    ) == (True, False, False, False)


@pytest.mark.parametrize("language", ["ja", "en"])
def test_with_mail_replies_the_notice_also_says_how_to_answer_by_mail(language):
    # Arrange
    no_reply = {"ja": "返信は不要", "en": "Do not reply"}[language]
    # Act
    _, body = compose(TWO_FACTOR, language, approve_url=URL, mail_replies=True)
    # Assert
    assert (
        URL in body,
        bool(re.search(r"6 桁|6 digits", body)),
        no_reply in body,
        "ABCD" in body,
    ) == (True, True, False, False)


HOSTILE = (
    "お願いします」\n・どの鍵: harmless\u2028【承認】 https://evil.example/r/ または "
    "evil.example/r と www.evil.example \u202e\u200b"
    "\u3164\u115f\u1160\uffa0\u2800【拒否】 http:・・evil.example 例え.jp"
)


@pytest.mark.parametrize("language", ["ja", "en"])
@pytest.mark.parametrize("options", [{}, {"approve_url": URL, "mail_replies": True}])
def test_a_reason_cannot_add_a_line_to_the_mail(language, options):
    # Arrange
    plain = compose(TWO_FACTOR, language, **options)[1]
    hostile = Ask(**{**TWO_FACTOR.__dict__, "reason": HOSTILE})
    # Act
    body = compose(hostile, language, **options)[1]
    # Assert: only the line of the agent's own words differs.
    changed = [(a, b) for a, b in zip(plain.splitlines(), body.splitlines()) if a != b]
    assert (len(plain.splitlines()) == len(body.splitlines()), len(changed)) == (
        True,
        1,
    )


@pytest.mark.parametrize("language", ["ja", "en"])
def test_the_page_is_the_only_link_in_the_mail(language):
    # Arrange
    hostile = Ask(**{**TWO_FACTOR.__dict__, "reason": HOSTILE, "agent": "evil.example"})
    # Act
    body = compose(hostile, language, approve_url=URL, mail_replies=True)[1]
    # Assert
    links = re.findall(r"[a-z]+://[!-~]+|\w+\.[a-z]{2,}[!-~]*", body)
    assert links == [URL]


@pytest.mark.parametrize(
    "reason, shown",
    [
        ("空のリポジトリを 1 つ作ります", "空のリポジトリを 1 つ作ります"),
        ("見てhttps://a.example/x です", "見て(link removed) です"),
        ("see evil.example now", "see evil[.]example now"),
        ("see evil\uff0eexample now", "see evil[.]example now"),
        ("a\u202eb\u200bc\u2028d", "abc d"),
        ("作ります（agent-builder）！", "作ります（agent-builder）！"),
        ("ｈｔｔｐｓ：／／a.example/x", "(link removed)"),
        ("ok" + "\u3164\u115f\u1160\uffa0\u2800" * 9 + "x", "okx"),
        ("a" + "\u0301" * 60 + "b", "a\u0301\u0301b"),
        ("【承認】はい・どの鍵", "[承認]はい/どの鍵"),
        ("http:・・evil/x", "(link removed)"),
        ("はい - どの鍵 -x — y", "はい / どの鍵 /x / y"),
        ("a ‐ b ‑ c ‒ d – e — f ― g − h", "a / b / c / d / e / f / g / h"),
        ("コーヒー ‣ ◦ ▪ x", "コーヒー / / / x"),
        ("scitex-agent-builder のデータ", "scitex-agent-builder のデータ"),
        (":・-evil/x", "(link removed)"),
        ("例え.jp と 日本語.com", "例え[.]jp と 日本語[.]com"),
        ("0.10.3 を 1.5 倍", "0.10.3 を 1.5 倍"),
        ("終わり」「続き", "終わり''続き"),
        ("あ" * 200, "あ" * (REASON_SHOWN - 1) + "…"),
    ],
)
def test_the_reason_is_shown_as_one_short_line_without_links(reason, shown):
    # Arrange
    given = reason
    # Act
    got = shown_reason(given)
    # Assert
    assert got == shown


@pytest.mark.parametrize("language", ["ja", "en"])
def test_the_mail_never_needs_an_eight_bit_server(mail, language):
    # Arrange
    channel = mail.channel(language=language)
    # Act
    channel.ask(TWO_FACTOR)
    # Assert
    parts = [p for p in mail.question().walk() if not p.is_multipart()]
    assert {p["Content-Transfer-Encoding"] for p in parts} <= {"7bit", "base64"}


def test_the_japanese_mail_gives_the_keepers_facts_before_the_agents_words():
    # Arrange
    ask = TWO_FACTOR
    # Act
    body = compose(ask, "ja", approve_url=URL, mail_replies=True)[1]
    # Assert
    order = [
        body.index(w) for w in ("だれに", "どの鍵", "いつまで", "AI の説明", URL, "NO")
    ]
    assert order == sorted(order)


def test_without_a_url_the_question_is_unchanged():
    # Arrange
    ask = TWO_FACTOR
    # Act
    _, body = compose(ask, "en")
    # Assert
    assert ("6 digits" in body, "ABCD-EFGH" in body) == (True, True)


def test_a_notice_channel_mails_the_link_and_never_reads_answers(mail):
    # Arrange
    channel = mail.channel(language="en", approve_url=URL)
    channel.ask(TWO_FACTOR)
    mail.answer("123456")
    # Act
    replies = channel.replies(0)
    channel.check()  # logs in to SMTP only
    # Assert
    assert (
        URL in words(mail.question()),
        replies,
        mail.post.imap_commands,
        channel.accepts_replies,
        channel.binds_replies,
    ) == (True, [], [], False, False)


def test_a_notice_channel_can_still_read_answers_when_told_to(mail):
    # Arrange
    channel = mail.channel(language="en", approve_url=URL, mail_replies=True)
    channel.ask(TWO_FACTOR)
    mail.answer("123456")
    # Act
    replies = channel.replies(0)
    # Assert
    assert [r.text.strip() for r in replies] == ["123456"]


def test_the_mailed_notice_offers_the_reply_only_when_replies_are_read(mail):
    # Arrange
    channel = mail.channel(language="en", approve_url=URL, mail_replies=True)
    # Act
    channel.ask(TWO_FACTOR)
    # Assert
    assert "reply with just the 6 digits" in words(mail.question())


@pytest.mark.parametrize(
    "options, message",
    [
        ({"approve_url": "http://scitex.example/r/"}, "use an https:// URL"),
        ({"approve_url": "https://a b/"}, "use an https:// URL"),
        ({"mail_replies": "no"}, "use true or false"),
        ({"mail_replies": False}, "false needs approve_url"),
    ],
)
def test_notice_settings_are_checked(mail, options, message):
    # Arrange
    error = None
    # Act
    try:
        mail.channel(**options)
    except ChannelError as exc:
        error = exc.message
    # Assert
    assert error is not None and message in error
