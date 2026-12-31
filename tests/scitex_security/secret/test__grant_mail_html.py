"""scitex_security.secret._grant_mail_html: the question as a picture.

Real local SMTP test server (``_grant_mail_servers``); no mocks.
"""

from __future__ import annotations

import re

import pytest
from test__grant_mail import ASK, Mail

from scitex_security.secret._grant_channel import Ask
from scitex_security.secret._grant_factor import parse_decision
from scitex_security.secret._grant_mail import plain_text
from scitex_security.secret._grant_mail_html import compose_html
from scitex_security.secret._grant_mail_text import REASON_SHOWN

URL = "https://scitex.example/security/keeper/review/"
TWO_FACTOR = Ask(**{**ASK.__dict__, "factors": ("code", "totp")})
HOSTILE = '</td><script>x</script><img src="https://evil.example/a"> & "q"'


def _ask(**changes) -> Ask:
    return Ask(**{**TWO_FACTOR.__dict__, **changes})


@pytest.fixture
def mail(tmp_path):
    box = Mail(tmp_path)
    yield box
    box.post.stop()


@pytest.mark.parametrize("language", ["ja", "en"])
def test_the_picture_names_the_agent_the_key_and_the_time(language):
    # Arrange
    ttl = {"ja": "30分", "en": "30m"}[language]
    # Act
    html = compose_html(TWO_FACTOR, language)
    # Assert
    assert re.findall(r"<b [^>]*>([^<]*)</b>", html) == ["agent-a", "tmp-token", ttl]


@pytest.mark.parametrize(
    "language, labels",
    [("ja", ["だれに", "どの鍵", "いつまで"]), ("en", ["Who", "Which key", "For how long"])],
)
def test_each_value_says_in_words_what_it_is(language, labels):
    # Arrange
    before_value = r"<span [^>]*>([^<]*)</span><br><b "
    # Act
    html = compose_html(_ask(agent="github-readonly"), language)
    # Assert
    assert re.findall(before_value, html) == labels


@pytest.mark.parametrize(
    "language, line", [("ja", "計算機: other-host"), ("en", "on host other-host")]
)
def test_the_host_stands_right_under_the_agents_name(language, line):
    # Arrange
    ask = _ask(host="other-host")
    # Act
    html = compose_html(ask, language)
    # Assert
    assert re.findall(r"<b [^>]*>agent-a</b><br><span [^>]*>([^<]*)<", html) == [line]


@pytest.mark.parametrize("language", ["ja", "en"])
@pytest.mark.parametrize("field", ["reason", "agent", "host", "use", "name"])
def test_nothing_from_outside_becomes_markup(language, field):
    # Arrange
    tags = re.compile(r"<[a-z/!][^>]*>", re.IGNORECASE)
    harmless = compose_html(_ask(**{field: "x"}), language)
    # Act
    hostile = compose_html(_ask(**{field: HOSTILE}), language)
    # Assert
    assert tags.findall(hostile) == tags.findall(harmless)


def test_a_long_reason_is_cut_as_in_the_text():
    # Arrange
    ask = _ask(reason="x" * 500)
    # Act
    html = compose_html(ask, "ja")
    # Assert
    assert "x" * (REASON_SHOWN - 1) + "…" in html and "x" * REASON_SHOWN not in html


@pytest.mark.parametrize("language", ["ja", "en"])
def test_a_use_only_question_says_that_the_key_is_not_released(language):
    # Arrange
    words = {"ja": "鍵そのものは渡しません", "en": "the key itself is not released"}
    # Act
    html = compose_html(_ask(use="GET example", releasable=False), language)
    # Assert
    assert (words[language] in html, "GET example" in html) == (True, True)


@pytest.mark.parametrize("language", ["ja", "en"])
def test_the_page_is_the_only_address_in_the_picture(language):
    # Arrange
    options = {"approve_url": URL, "mail_replies": True}
    # Act
    html = compose_html(TWO_FACTOR, language, **options)
    # Assert
    assert re.findall(r"https?://[^\"<\s]+", html) == [URL]


@pytest.mark.parametrize("language", ["ja", "en"])
@pytest.mark.parametrize("replies", [False, True])
def test_the_six_digits_are_offered_only_when_replies_are_read(language, replies):
    # Arrange
    options = {"approve_url": URL, "mail_replies": replies}
    # Act
    html = compose_html(TWO_FACTOR, language, **options)
    # Assert
    assert bool(re.search(r"6 桁|6 digits", html)) is replies


def test_without_an_authenticator_the_picture_shows_the_code_to_type():
    # Arrange
    ask = ASK
    # Act
    html = compose_html(ask, "ja")
    # Assert
    assert "「OK ABCD-EFGH」と返信" in html


def test_every_icon_of_the_picture_travels_inside_the_mail(mail):
    # Arrange
    channel = mail.channel(language="ja")
    # Act
    channel.ask(TWO_FACTOR)
    question = mail.question()
    html = question.get_body(("html",)).get_content()
    inside = {
        p["Content-ID"].strip("<>")
        for p in question.walk()
        if p.get_content_type() == "image/png"
    }
    # Assert
    assert set(re.findall(r'src="cid:([^"]+)"', html)) == inside != set()


@pytest.mark.parametrize(
    "opening",
    ["", "<blockquote>", '<div class="q">', "<p>", "<hr>", "<table><tr><td>"],
)
@pytest.mark.parametrize("answer", ["NO", "123456"])
def test_an_answer_directly_before_the_quoted_mail_counts(mail, answer, opening):
    # Arrange
    mail.channel(language="ja").ask(TWO_FACTOR)
    question = mail.question()
    quoted = question.get_body(("html",)).get_content()
    reply = type(question)(policy=question.policy)
    alone = parse_decision(answer)
    # Act
    reply.set_content(f"{answer}{opening}{quoted}", subtype="html")
    # Assert
    assert parse_decision(plain_text(reply)) == alone


def test_a_reply_written_above_the_quoted_picture_keeps_its_first_line(mail):
    # Arrange
    channel = mail.channel(language="ja")
    channel.ask(TWO_FACTOR)
    question = mail.question()
    quoted = question.get_body(("html",)).get_content()
    reply = type(question)(policy=question.policy)
    # Act
    reply.set_content(f"<div>123456</div>{quoted}", subtype="html")
    # Assert
    assert plain_text(reply).split()[0] == "123456"
