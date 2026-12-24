"""scitex_security.secret._grant_channel: the question, the command channel,
and loading a channel by name.

The command channel runs a real helper program (_grant_channel_cmd.py) in a
temp directory; the question is rendered by the real scitex-notification
template; no mocks.
"""

from __future__ import annotations

import json
import shutil
import sys
import time

import pytest
from _grant_fixtures import (  # noqa: F401
    CHANNEL_CMD,
    FakeChannel,
    ge,
    refusal_text,
)

from scitex_security.secret import GrantSettings
from scitex_security.secret._grant_channel import (
    Ask,
    CommandChannel,
    Reply,
    channel_for,
    load_channel,
    notice_data,
)

ASK = Ask(
    grant_id="g-20260101000000-0a0b0c0d",
    event_id="secret-grant:g-20260101000000-0a0b0c0d",
    name="tmp-token.gpg",
    agent="agent-a",
    host="dummy-host",
    reason="r" * 160,
    ttl_s=1800,
    code="ABCDEFGH",
    answer_within_s=1800,
)


def _channel(mail, ask_mode="ask", replies_mode="replies") -> CommandChannel:
    return CommandChannel(
        [
            sys.executable,
            str(CHANNEL_CMD),
            ask_mode,
            str(mail),
            "{event_id}",
            "{notice_file}",
        ],
        [sys.executable, str(CHANNEL_CMD), replies_mode, str(mail)],
    )


def test_the_question_passes_the_real_notice_template_with_the_longest_reason():
    # Arrange
    stxn = pytest.importorskip("scitex_notification")
    # Act
    subject, body = stxn.render_template("notice", notice_data(ASK))
    # Assert
    # scitex-notification owns the form of the prefix; the rest is ours.
    assert (
        subject.endswith(
            "agent-a] NEEDS-YOU: secret tmp-token for agent-a, 30m?",
        ),
        'A) approve: reply "OK ABCD-EFGH"' in body,
        "-> recommend: B" in body,
        "reason given by the agent: " + "r" * 160 in body,
        "g-20260101000000-0a0b0c0d" in body,
    ) == (
        True,
        True,
        True,
        True,
        True,
    )


def test_ask_hands_the_question_to_the_program_and_leaves_no_copy_behind(tmp_path):
    # Arrange
    channel = _channel(tmp_path)
    # Act
    channel.ask(ASK)
    kept = json.loads((tmp_path / "asked" / f"{ASK.event_id}.json").read_text())
    # Assert
    assert (kept, list(tmp_path.glob("scitex-grant.*"))) == (notice_data(ASK), [])


def test_ask_fails_loudly_when_the_program_fails(tmp_path):
    # Arrange
    channel = _channel(tmp_path, ask_mode="broken")
    # Act
    message = refusal_text(channel.ask, ASK)
    # Assert
    assert message == ("approval channel: the ask command exited 3: dummy mail is down")


def test_a_leading_tilde_in_a_configured_word_means_the_home_directory(ge):
    # Arrange
    shutil.copyfile(CHANNEL_CMD, ge.home / "mail-cmd.py")
    channel = CommandChannel(
        [
            sys.executable,
            "~/mail-cmd.py",
            "ask",
            str(ge.mail),
            "{event_id}",
            "{notice_file}",
        ],
        ["true"],
    )
    # Act
    channel.ask(ASK)
    # Assert
    assert (ge.mail / "asked" / f"{ASK.event_id}.json").is_file()


def test_ask_fails_loudly_when_the_program_does_not_exist(tmp_path):
    # Arrange
    channel = CommandChannel([str(tmp_path / "missing")], ["true"])
    # Act
    message = refusal_text(channel.ask, ASK)
    # Assert
    assert message == (
        "approval channel: could not run the ask command (FileNotFoundError)"
    )


def test_replies_are_read_as_json_lines(tmp_path):
    # Arrange
    rows = [
        {"event_id": "e1", "reply_id": "r1", "verified": True, "text": "OK ABCD-EFGH"},
        {"event_id": None, "reply_id": 7, "verified": False, "text": None},
    ]
    (tmp_path / "replies.jsonl").write_text("\n".join(map(json.dumps, rows)) + "\n\n")
    # Act
    got = _channel(tmp_path).replies(time.time() - 60)
    # Assert
    assert got == [
        Reply("e1", "r1", True, "OK ABCD-EFGH"),
        Reply("", "7", False, ""),
    ]


@pytest.mark.parametrize("value", ['"true"', "1", '"yes"', "null"])
def test_only_the_json_value_true_counts_as_verified(tmp_path, value):
    # Arrange
    (tmp_path / "replies.jsonl").write_text(
        '{"event_id": "e", "reply_id": "r", "verified": %s, "text": "OK"}\n' % value
    )
    # Act
    (reply,) = _channel(tmp_path).replies(time.time())
    # Assert
    assert reply.verified is False


@pytest.mark.parametrize(
    "line", ["not json", '{"event_id": "e"}', '["a list"]', '{"reply_id": "r"}']
)
def test_a_line_that_is_not_a_reply_is_an_error_not_silence(tmp_path, line):
    # Arrange
    (tmp_path / "replies.jsonl").write_text(line + "\n")
    # Act
    message = refusal_text(_channel(tmp_path).replies, time.time())
    # Assert
    assert message.startswith("approval channel: the replies command printed a line")


def test_the_command_channel_needs_both_programs():
    # Arrange
    options = {"ask": ["true"]}
    # Act
    message = refusal_text(load_channel, "command", options)
    # Assert
    assert message.startswith("the command channel needs channel_options.ask and")


@pytest.mark.parametrize(
    "trust",
    [
        {},
        {"trust_command_verified": False},
        {"trust_command_verified": "true"},
        {"trust_command_verified": 1},
    ],
)
def test_the_command_channel_is_refused_unless_its_programs_are_trusted(
    tmp_path, trust
):
    # Arrange: the two programs decide which reply counts as verified, so
    # the operator has to say so in exactly one way: the YAML value true.
    settings = GrantSettings(
        dir=tmp_path,
        store=tmp_path,
        recipients=tmp_path,
        channel="command",
        channel_options={"ask": ["true"], "replies": ["true"], **trust},
    )
    # Act
    text = refusal_text(channel_for, settings)
    # Assert
    assert text.startswith(
        "the command channel trusts its programs to say which reply is verified"
    )


def test_no_channel_name_is_an_error_that_says_what_to_set():
    # Arrange
    name = ""
    # Act
    message = refusal_text(load_channel, name)
    # Assert
    assert message.startswith("no approval channel is configured: set secret_grants")


def test_a_channel_is_loaded_from_a_module_factory_with_its_options():
    # Arrange
    name = "_grant_fixtures:make_channel"
    # Act
    channel = load_channel(name, {"fail": True})
    # Assert
    assert (type(channel).__name__, channel.fail) == ("FakeChannel", True)


@pytest.mark.parametrize(
    "name, start",
    [
        ("smoke-signals", "unknown approval channel 'smoke-signals'"),
        ("_grant_fixtures:nothing_here", "cannot load approval channel"),
        ("no_such_module_xyz:f", "cannot load approval channel"),
        ("_grant_fixtures:not_a_channel", "approval channel '_grant_fixtures:not_a"),
    ],
)
def test_a_channel_that_cannot_be_loaded_is_refused(name, start):
    # Arrange
    options = {}
    # Act
    message = refusal_text(load_channel, name, options)
    # Assert
    assert message.startswith(start)


@pytest.mark.parametrize(
    "use,releasable,first",
    [
        ("", True, "Release secret 'tmp-token'"),
        ("HTTPS to https://a.example only: GET /x", False, "USE ONLY:"),
        ("HTTPS to https://a.example only: GET /x", True, "RELEASE secret 'tmp-token'"),
    ],
)
def test_the_first_line_says_truthfully_whether_the_value_is_released(
    use, releasable, first
):
    # Arrange
    from dataclasses import replace

    from scitex_security.secret._grant_mail import compose

    ask = replace(ASK, use=use, releasable=releasable)
    # Act
    notice = notice_data(ask)["questions"][0]["text"]
    mail = compose(ask, "en")[1].splitlines()[0]
    # Assert: the short mail says the same with its own words.
    said = "USE ONLY:" if first == "USE ONLY:" else "RELEASE:"
    assert (notice.startswith(first), mail.startswith(said)) == (True, True)
