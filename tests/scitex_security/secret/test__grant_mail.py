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


def words(message) -> str:
    """The plain text of a mail the keeper sent."""
    return message.get_body(("plain",)).get_content()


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
    channel = mail.channel(language="en")
    # Act
    channel.ask(ASK)
    q = mail.question()
    index = {
        mid: row["event"]
        for mid, row in json.loads((mail.root / "mail-sent.json").read_text()).items()
    }
    # Assert
    assert (
        len(mail.post.sent),
        str(q["From"]),
        str(q["To"]),
        str(q["Subject"]),
        index,
        'To approve, reply "OK ABCD-EFGH"' in words(q),
        'Agent\'s words: "rotate the dummy record"' in words(q),
        oct((mail.root / "mail-sent.json").stat().st_mode & 0o777),
    ) == (
        1,
        USER,
        OPERATOR,
        "[SciTeX keeper] approve? tmp-token → agent-a (30m)",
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
        "- だれに\n    agent-a (dummy-host)\n- どの鍵\n    tmp-token\n" in words(q),
        "認証アプリの keeper 用の 6 桁だけを返信" in words(q),
        "（照合コード: ABCD-EFGH — 入力不要）" in words(q),
    ) == (
        "[SciTeX][agent-a] NEEDS-YOU: 鍵の承認：agent-aへ30分（tmp-token）",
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
def test_a_threaded_reply_from_the_operator_to_the_keeper_is_verified(mail):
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
    ],
)
def test_another_sender_or_another_mailbox_is_reported_but_not_verified(mail, change):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", **change)
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert (reply.event_id, reply.verified) == (ASK.event_id, False)


@pytest.mark.parametrize(
    "auth",
    ["", "x; dkim=pass", "mx.example.invalid; dkim=fail; dmarc=fail", PASS_AUTH],
)
def test_the_authentication_header_decides_nothing_by_default(mail, auth):
    # Arrange: on a provider that writes no verdict of its own, this header is
    # whatever the sender wrote, so it must neither help nor hurt.
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", auth=auth)
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert reply.verified is True


@pytest.mark.parametrize(
    "auth, verified",
    [
        (PASS_AUTH, True),
        ("mx.example.invalid; dkim=fail; dmarc=fail", False),
        ("mx.example.invalid; dkim=fail; dkim=pass", False),
        ("mx.example.invalid; spf=pass", False),
        ("mx.attacker.invalid; dkim=pass; dmarc=pass", False),
        ("", False),
    ],
)
def test_where_the_server_is_trusted_its_verdict_must_pass_with_no_fail_at_all(
    mail, auth, verified
):
    # Arrange
    channel = mail.channel(
        authserv_id="mx.example.invalid", trust_authentication_results=True
    )
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", auth=auth)
    # Act
    (reply,) = channel.replies(time.time() - 60)
    # Assert
    assert reply.verified is verified


def test_a_verdict_the_sender_wrote_below_the_servers_does_not_count(mail):
    # Arrange: the trusted server's header is on top and says fail; the
    # sender slipped in a passing one of its own further down.
    channel = mail.channel(
        authserv_id="mx.example.invalid", trust_authentication_results=True
    )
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


def test_trusting_the_header_needs_the_name_of_the_server(mail):
    # Arrange
    options = dict(mail.options, trust_authentication_results=True)
    # Act
    message = refusal_text(load_channel, "mail", options)
    # Assert
    assert message.startswith(
        "channel_options.trust_authentication_results needs authserv_id"
    )


def test_a_matching_subject_without_the_message_id_is_not_reported_at_all(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH", In_Reply_To="<something-else@example.invalid>")
    # Act
    replies = channel.replies(time.time() - 60)
    # Assert
    assert replies == []


def test_a_flood_of_other_mail_under_the_operators_name_does_not_hide_the_answer(mail):
    # Arrange: 60 mails "from the operator" that answer nothing of ours.
    channel = mail.channel()
    channel.ask(ASK)
    for i in range(60):
        mail.answer(f"noise {i}", In_Reply_To=f"<noise-{i}@example.invalid>")
    mail.answer("OK ABCD-EFGH")
    # Act
    replies = channel.replies(time.time() - 60)
    # Assert
    assert [(r.reply_id, r.text.strip()) for r in replies] == [
        ("imap:7:61", "OK ABCD-EFGH")
    ]


def test_too_many_answers_to_one_question_is_an_error_not_a_truncation(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    for _ in range(51):
        mail.answer("OK AAAA-AAAA")
    # Act
    message = refusal_text(channel.replies, time.time() - 60)
    # Assert
    assert message == (
        "mail channel: 51 answers to open questions (more than 50); "
        "refusing to pick among them"
    )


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


def _commands(mail) -> list:
    """What the client asked the IMAP server to do. CAPABILITY is left out:
    whether the library asks for it again after login differs between Python
    versions, and it reads nothing."""
    return [c for c in mail.post.imap_commands if c != "CAPABILITY"]


def test_the_mailbox_is_only_ever_read(mail):
    # Arrange
    channel = mail.channel()
    channel.ask(ASK)
    mail.answer("OK ABCD-EFGH")
    # Act
    channel.replies(time.time() - 60)
    # Assert
    assert _commands(mail) == [
        "LOGIN",
        "EXAMINE",
        "UID SEARCH",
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
def _two_factor_engine(stored, **options):
    box = Mail(stored.root / "mail", **options)
    # Real time: the channel dates its questions with the wall clock.
    clock = FakeClock(time.time())
    enroll(stored, clock)
    engine = stored.engine(box.channel(), clock, factors=("code", "totp"))
    return box, clock, engine


def test_the_keeper_asks_by_mail_and_releases_on_a_two_factor_reply(stored):
    # Arrange
    box, clock, engine = _two_factor_engine(stored, language="ja")
    engine.request("tmp-token", "rotate the dummy record", "30m", CALLER)
    code = words(box.question()).split("照合コード: ")[1][:9]
    box.answer(f"「ＯＫ　{code}　{app_code(clock)}」")
    # Act
    (grant,) = engine.poll(force=True)
    data = engine.read("tmp-token", CALLER)
    box.post.stop()
    # Assert
    assert (grant.state, data) == ("approved", SECRET)


def test_a_forged_mail_with_the_right_code_and_a_forged_pass_approves_nothing(stored):
    # Arrange: what an agent that can read the operator's mailbox can send: his
    # From line, the right thread, the right code, a made-up "dkim=pass" --
    # everything except the authenticator code.
    box, _clock, engine = _two_factor_engine(stored)
    engine.request("tmp-token", "rotate the dummy record", "30m", CALLER)
    code = words(box.question()).split("照合コード: ")[1][:9]
    box.answer(f"OK {code}", auth="x; dkim=pass; dmarc=pass")
    box.answer("000000", auth="x; dkim=pass; dmarc=pass")
    # Act
    settled = engine.poll(force=True)
    box.post.stop()
    (grant,) = engine.status(CALLER)
    # Assert: both forgeries were read (two wrong answers) and neither approved.
    assert (settled, grant.state, grant.bad_codes) == ([], "pending", 2)


def test_the_mail_channel_cannot_run_without_the_authenticator_factor(stored):
    # Arrange
    box = Mail(stored.root / "mail")
    # Act
    message = refusal_text(stored.engine, box.channel(), FakeClock())
    box.post.stop()
    # Assert
    assert message == (
        "this approval channel needs the totp approval factor(s) "
        "(secret_grants.factors)"
    )


@pytest.mark.parametrize(
    "extra",
    [{}, {"trust_authentication_results": True, "authserv_id": "mx.example.invalid"}],
)
def test_no_setting_lets_the_mail_channel_start_with_the_code_alone(stored, extra):
    # Arrange
    from scitex_security.secret._grant_channel import channel_for

    box = Mail(stored.root / "mail", **extra)
    options = {k: v for k, v in box.options.items() if k != "state_dir"}
    code_only = replace(stored.settings, channel="mail", channel_options=options)
    # Act
    message = refusal_text(channel_for, code_only)
    box.post.stop()
    # Assert
    assert message == (
        "the mail channel needs the 'totp' approval factor "
        "(secret_grants.factors): mail alone proves nothing"
    )


def test_the_operator_is_mailed_when_the_authenticator_locks(mail):
    # Arrange
    channel = mail.channel()
    # Act
    channel.alert("10 wrong authenticator codes in 24 hours")
    alert = mail.question()
    # Assert
    assert (
        str(alert["To"]),
        str(alert["Subject"]),
        (mail.root / "mail-sent.json").exists(),
    ) == (
        OPERATOR,
        "[scitex-security] ALERT: 10 wrong authenticator codes in 24 hours",
        False,
    )


def test_check_logs_in_to_both_servers_and_changes_nothing(mail):
    # Arrange
    channel = mail.channel()
    # Act
    channel.check()
    # Assert
    assert (mail.post.sent, _commands(mail)) == ([], ["LOGIN", "EXAMINE", "LOGOUT"])


def test_check_fails_on_a_wrong_password(mail):
    # Arrange
    channel = mail.channel()
    mail.password_file.write_text("not-the-password\n")
    # Act
    message = refusal_text(channel.check)
    # Assert
    assert message == "mail channel: SMTP login failed (SMTPAuthenticationError)"


@pytest.mark.parametrize(
    "use,releasable,first",
    [
        ("HTTPS to https://a.example only: GET /x", False, "使用のみ"),
        ("HTTPS to https://a.example only: GET /x", True, "貸し出し"),
    ],
)
def test_the_japanese_mail_says_whether_the_value_is_released(use, releasable, first):
    # Arrange
    from dataclasses import replace

    from scitex_security.secret._grant_channel import Ask
    from scitex_security.secret._grant_mail import compose

    ask = Ask(
        grant_id="g-20260101000000-0a0b0c0d",
        event_id="secret-grant:g-20260101000000-0a0b0c0d",
        name="tmp-token.gpg",
        agent="agent-a",
        host="dummy-host",
        reason="update the dummy record",
        ttl_s=1800,
        code="K7Q2M9XD",
        answer_within_s=1800,
    )
    ask = replace(ask, use=use, releasable=releasable)
    # Act
    line = compose(ask, "ja")[1].splitlines()[0]
    # Assert
    assert line.startswith(first + ":")
