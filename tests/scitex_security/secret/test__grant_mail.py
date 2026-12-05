"""scitex_security.secret._grant_mail: the keeper's own mail channel.

The channel's production code (smtplib, imaplib) talks to small SMTP and
IMAP servers on 127.0.0.1 (see _grant_mail_servers.py); nothing in the
package is replaced. Real gpg for the end-to-end case. Dummy values only.
A test that checks several facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import email
import email.policy
import json
import time
from dataclasses import replace
from email.message import EmailMessage

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    SECRET,
    FakeClock,
    app_code,
    enroll,
    ge,
    refusal_text,
    stored,
)
from _grant_mail_servers import PASSWORD, USER, Post

from scitex_security.secret._grant_channel import Ask, load_channel
from scitex_security.secret._grant_mail import MailChannel, plain_text

OPERATOR = "operator@example.invalid"
PASS_AUTH = (
    "mx.example.invalid; spf=pass smtp.mailfrom=example.invalid; dkim=pass; dmarc=pass"
)
ASK = Ask(
    grant_id="g-20260101000000-0a0b0c0d",
    event_id="secret-grant:g-20260101000000-0a0b0c0d",
    name="tmp-token.gpg",
    agent="agent-a",
    host="dummy-host",
    reason="rotate the dummy record",
    ttl_s=1800,
    code="ABCDEFGH",
    answer_within_s=1800,
)


class Mail:
    """A running pair of servers and a channel configured for them."""

    def __init__(self, root, **options):
        self.root = root
        self.post = Post()
        smtp_port, imap_port = self.post.start()
        self.password_file = root / "mail-password"
        self.password_file.write_text(PASSWORD + "\n")
        self.password_file.chmod(0o600)
        self.options = {
            "address": USER,
            "operator": OPERATOR,
            "password_file": str(self.password_file),
            "smtp": {"host": "127.0.0.1", "port": smtp_port, "security": "none"},
            "imap": {"host": "127.0.0.1", "port": imap_port, "security": "none"},
            "state_dir": str(root),
            "timeout": 20,
        }
        self.options.update(options)

    def channel(self, **options) -> MailChannel:
        return MailChannel(dict(self.options, **options))

    def question(self, index: int = -1):
        raw = self.post.sent[index]
        return email.message_from_bytes(raw, policy=email.policy.default)

    def answer(self, text, *, question=None, auth=PASS_AUTH, **headers) -> None:
        """Put a reply in the keeper's inbox, as a receiving server would."""
        question = question if question is not None else self.question()
        reply = EmailMessage()
        if auth:
            reply["Authentication-Results"] = auth
        reply["From"] = headers.pop("From", OPERATOR)
        reply["To"] = headers.pop("To", USER)
        reply["Subject"] = "Re: " + str(question["Subject"])
        reply["In-Reply-To"] = headers.pop("In_Reply_To", str(question["Message-ID"]))
        for name, value in headers.items():
            reply[name.replace("_", "-")] = value
        reply.set_content(text)
        self.post.inbox.append(reply.as_bytes())


@pytest.fixture
def mail(tmp_path):
    box = Mail(tmp_path)
    yield box
    box.post.stop()


# ----------------------------------------------------------------------- ask
def test_the_question_is_mailed_from_the_keeper_to_the_operator_only(mail):
    # Arrange
    channel = mail.channel()
    # Act
    channel.ask(ASK)
    q = mail.question()
    index = json.loads((mail.root / "mail-sent.json").read_text())
    # Assert
    assert (
        len(mail.post.sent),
        str(q["From"]),
        str(q["To"]),
        str(q["Subject"]),
        index,
        '   A) approve: reply "OK ABCD-EFGH" on the first line' in q.get_content(),
        "reason given by the agent: rotate the dummy record" in q.get_content(),
        oct((mail.root / "mail-sent.json").stat().st_mode & 0o777),
    ) == (
        1,
        USER,
        OPERATOR,
        "[scitex-security] NEEDS-YOU: secret tmp-token for agent-a, 30m?",
        {str(q["Message-ID"]): ASK.event_id},
        True,
        True,
        "0o600",
    )


def test_the_japanese_question_asks_for_the_authenticator_code(mail):
    # Arrange
    channel = mail.channel(
        language="ja", subject="[SciTeX][{agent}] NEEDS-YOU: {title}"
    )
    two_factor = Ask(**{**ASK.__dict__, "factors": ("code", "totp")})
    # Act
    channel.ask(two_factor)
    q = mail.question()
    # Assert
    assert (
        str(q["Subject"]),
        "1. 秘密「tmp-token」を agent-a に 30分 貸し出しますか？" in q.get_content(),
        "   A) 承認: 返信の1行目に「OK ABCD-EFGH 123456」と書く" in q.get_content(),
        "30分以内に返信がなければ失効" in q.get_content(),
    ) == (
        "[SciTeX][agent-a] NEEDS-YOU: 秘密 tmp-token を agent-a に 30分 貸し出しますか",
        True,
        True,
        True,
    )


def test_a_wrong_password_sends_nothing_and_remembers_nothing(mail):
    # Arrange
    mail.password_file.write_text("not-the-password\n")
    channel = mail.channel()
    # Act
    message = refusal_text(channel.ask, ASK)
    # Assert
    assert (message, mail.post.sent, (mail.root / "mail-sent.json").exists()) == (
        "mail channel: the question was not sent (SMTPAuthenticationError)",
        [],
        False,
    )


def test_a_refused_recipient_is_an_error_and_nothing_is_remembered(mail):
    # Arrange
    mail.post.refuse_recipient = True
    channel = mail.channel()
    # Act
    message = refusal_text(channel.ask, ASK)
    # Assert
    assert (
        message.startswith("mail channel: the question was not sent"),
        (mail.root / "mail-sent.json").exists(),
    ) == (
        True,
        False,
    )


@pytest.mark.parametrize(
    "mode, start",
    [
        (0o644, "mail channel: REFUSING"),
        (None, "mail channel: password file"),
    ],
)
def test_a_password_file_others_can_read_or_that_is_missing_is_refused(
    mail, mode, start
):
    # Arrange
    channel = mail.channel()
    mail.password_file.chmod(mode) if mode else mail.password_file.unlink()
    # Act
    message = refusal_text(channel.ask, ASK)
    # Assert
    assert (message.startswith(start), mail.post.sent) == (True, [])


def test_the_password_never_appears_in_what_the_channel_writes(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH")
    channel.replies(time.time() - 60)
    # Act
    written = (mail.root / "mail-sent.json").read_text() + mail.post.sent[0].decode()
    # Assert
    assert PASSWORD not in written


# ------------------------------------------------------------------- replies
def test_a_threaded_authenticated_reply_from_the_operator_is_verified(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH\n\n> the quoted question\n")
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert (
        reply.event_id,
        reply.reply_id,
        reply.verified,
        reply.text.splitlines()[0],
    ) == (
        ASK.event_id,
        "imap:7:1",
        True,
        "OK ABCD-EFGH",
    )


@pytest.mark.parametrize(
    "change",
    [
        {"From": "someone-else@example.invalid"},
        {"From": f"{OPERATOR}, someone-else@example.invalid"},
        {"To": "another-box@example.invalid"},
        {"auth": "mx.example.invalid; dkim=fail; dmarc=fail"},
        {"auth": "mx.example.invalid; spf=pass"},
        {"auth": "mx.example.invalid; dkim=pass; dmarc=fail"},
        {"auth": ""},
    ],
)
def test_anything_less_is_reported_but_not_verified(mail, change):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", **change)
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert (reply.event_id, reply.verified) == (ASK.event_id, False)


def test_a_verdict_the_sender_wrote_below_the_servers_does_not_count(mail):
    # Arrange: the receiving server's header is on top and says fail; the
    # sender slipped in a passing one of its own further down.
    channel = mail.channel()
    channel.ask(ASK)
    q = mail.question()
    raw = (
        "Authentication-Results: mx.example.invalid; dkim=fail; dmarc=fail\r\n"
        f"From: {OPERATOR}\r\nTo: {USER}\r\n"
        f"Authentication-Results: {PASS_AUTH}\r\n"
        f"In-Reply-To: {q['Message-ID']}\r\nSubject: Re: x\r\n\r\nOK ABCD-EFGH\r\n"
    )
    mail.post.inbox.append(raw.encode())
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert reply.verified is False


def test_with_authserv_id_set_only_that_servers_verdict_counts(mail):
    # Arrange
    channel = mail.channel(authserv_id="mx.example.invalid")
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", auth="mx.attacker.invalid; dkim=pass; dmarc=pass")
    mail.answer("OK ABCD-EFGH")
    # Act
    replies = channel.replies(time.time() - 60)
    # Assert
    assert [r.verified for r in replies] == [False, True]


def test_a_matching_subject_without_the_message_id_is_not_reported_at_all(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", In_Reply_To="<something-else@example.invalid>")
    # Act
    replies = channel.replies(time.time() - 60)
    # Assert
    assert replies == []


def test_replies_come_back_oldest_first_and_oversized_mail_is_skipped(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("NO")
    mail.answer("x" * (1024 * 1024 + 10))
    mail.answer("OK ABCD-EFGH")
    # Act
    replies = channel.replies(time.time() - 60)
    # Assert
    assert [(r.reply_id, r.text.strip()) for r in replies] == [
        ("imap:7:1", "NO"),
        ("imap:7:3", "OK ABCD-EFGH"),
    ]


def test_the_mailbox_is_only_ever_read(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH")
    # Act
    channel.replies(time.time() - 60)
    # Assert
    assert mail.post.imap_commands == [
        "CAPABILITY",
        "LOGIN",
        "EXAMINE",
        "UID SEARCH",
        "UID FETCH",
        "UID FETCH",
        "LOGOUT",
    ]


def test_before_any_question_was_sent_the_mailbox_is_not_even_opened(mail):
    # Arrange
    channel = mail.channel()
    # Act
    replies = channel.replies(time.time() - 60)
    # Assert
    assert (replies, mail.post.imap_commands) == ([], [])


def test_a_mailbox_that_cannot_be_read_is_an_error_not_an_empty_answer(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.password_file.write_text("not-the-password\n")
    # Act
    message = refusal_text(channel.replies, time.time() - 60)
    # Assert
    assert message == "mail channel: the mailbox could not be read (error)"


def test_an_html_only_reply_is_read_as_text():
    # Arrange
    message = EmailMessage()
    message.set_content("<div>OK ABCD-EFGH</div><div>thanks</div>", subtype="html")
    # Act
    text = plain_text(message)
    # Assert
    assert text.splitlines()[0] == "OK ABCD-EFGH"


# --------------------------------------------------------------------- config
@pytest.mark.parametrize(
    "change, start",
    [
        ({"address": ""}, "the mail channel needs channel_options.address"),
        ({"operator": ""}, "the mail channel needs channel_options.operator"),
        ({"password_file": ""}, "the mail channel needs channel_options.password_file"),
        ({"smtp": {}}, "the mail channel needs channel_options.smtp.host"),
        (
            {"imap": "imap.example.invalid"},
            "the mail channel needs channel_options.imap.host",
        ),
        (
            {"smtp": {"host": "smtp.example.invalid", "security": "none"}},
            "channel_options.smtp.security: none is only allowed for localhost",
        ),
        (
            {"imap": {"host": "imap.example.invalid", "security": "starttls"}},
            "channel_options.imap.security: use ssl",
        ),
        ({"language": "xx"}, "channel_options.language: use en or ja"),
    ],
)
def test_a_configuration_that_cannot_work_is_refused(mail, change, start):
    # Arrange
    options = dict(mail.options, **change)
    # Act
    message = refusal_text(load_channel, "mail", options)
    # Assert
    assert message.startswith(start)


# ----------------------------------------------------------------- end to end
def test_the_keeper_asks_by_mail_and_releases_on_a_two_factor_reply(stored):
    # Arrange
    box = Mail(stored.root / "mail", language="ja")
    clock = FakeClock()
    enroll(stored, clock)
    engine = stored.engine(box.channel(), clock, factors=("code", "totp"))
    engine.request("tmp-token", "rotate the dummy record", "30m", CALLER)
    code = box.question().get_content().split("「OK ")[1][:9]
    box.answer(f"「ＯＫ　{code}　{app_code(clock)}」")
    # Act
    (grant,) = engine.poll(force=True)
    data = engine.read("tmp-token", CALLER)
    box.post.stop()
    # Assert
    assert (grant.state, data) == ("approved", SECRET)


def test_a_forged_mail_with_the_right_code_approves_nothing(stored):
    # Arrange: a mail "from the operator" that fails authentication.
    box = Mail(stored.root / "mail")
    engine = stored.engine(box.channel(), FakeClock())
    engine.request("tmp-token", "rotate the dummy record", "30m", CALLER)
    code = box.question().get_content().split('"OK ')[1][:9]
    box.answer(f"OK {code}", auth="mx.example.invalid; spf=fail; dkim=none; dmarc=fail")
    # Act
    settled = engine.poll(force=True)
    box.post.stop()
    # Assert
    assert (settled, engine.status(CALLER)[0].state) == ([], "pending")


@pytest.mark.parametrize(
    "auth, allowed, verified",
    [
        ("", True, True),
        ("mx.example.invalid; none", True, True),
        ("", False, False),
        ("mx.example.invalid; dkim=fail", True, False),
        ("mx.example.invalid; spf=pass", True, False),
    ],
)
def test_mail_without_any_verdict_counts_only_when_explicitly_allowed(
    mail, auth, allowed, verified
):
    # Arrange
    channel = mail.channel(allow_unauthenticated=allowed)
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", auth=auth)
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert reply.verified is verified


def test_unauthenticated_mail_is_refused_without_the_authenticator_factor(stored):
    # Arrange
    from scitex_security.secret._grant_channel import channel_for

    box = Mail(stored.root / "mail", allow_unauthenticated=True)
    options = {k: v for k, v in box.options.items() if k != "state_dir"}
    code_only = replace(stored.settings, channel="mail", channel_options=options)
    both = replace(code_only, factors=("code", "totp"))
    # Act
    message = refusal_text(channel_for, code_only)
    accepted = type(channel_for(both)).__name__
    box.post.stop()
    # Assert
    assert (message, accepted) == (
        "channel_options.allow_unauthenticated needs the 'totp' approval "
        "factor (secret_grants.factors)",
        "MailChannel",
    )
