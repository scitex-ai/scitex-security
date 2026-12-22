"""scitex_security.secret._grant_mail_text: notice mode (approve_url).

The question becomes a plain notice with a link to the console page; the
keeper then never opens the mailbox for answers. Real local SMTP/IMAP test
servers (``_grant_mail_servers``); no mocks.
"""

from __future__ import annotations

import re

import pytest
from test__grant_mail import ASK, Mail

from scitex_security.secret._grant_channel import Ask, ChannelError
from scitex_security.secret._grant_mail_text import compose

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
        URL in mail.question().get_content(),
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
    assert "reply with just the 6 digits" in mail.question().get_content()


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
