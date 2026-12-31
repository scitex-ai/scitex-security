#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_mail_text.py

"""What the ``mail`` approval channel writes, and how it reads a reply's text.

Kept apart from the transport (``_grant_mail``): the wording is read on a
phone and is changed far more often than SMTP or IMAP handling.

Two kinds of question:

* reply mode (default): the operator answers the mail with his
  authenticator's six digits (``approve_totp``);
* notice mode (``channel_options.approve_url``): the mail carries only who
  asks for what and a link to the operator console page, no code and no
  reply instructions (``approve_web``); answers by mail are not read;
* both (``approve_url`` with ``mail_replies: true``): the link first, then the
  reply with six digits as the way out when the page does not open
  (``approve_web_or_mail``).
"""

from __future__ import annotations

import re
import unicodedata

from ._grant_channel import Ask
from ._grant_model import format_ttl, show_code

TEXT = {
    "en": {
        "title": "approve? {name} → {agent} ({ttl})",
        "question": "RELEASE: {agent} ({host}) asks to receive secret '{name}' "
        "for {ttl}.",
        "question_use": "USE ONLY: {agent} ({host}) asks to use secret '{name}' "
        "for {ttl} (the value is never released).",
        "question_both": "RELEASE: {agent} ({host}) asks to receive secret "
        "'{name}' for {ttl} (it may also use it through the keeper).",
        "use": "Allowed use: {use}",
        "reason": 'Agent\'s words: "{reason}"',
        "approve_totp": "To approve, reply with just the 6 digits from your "
        "authenticator app. To refuse, reply NO (unanswered, it lapses after "
        "{window}).",
        "approve": 'To approve, reply "OK {code}". To refuse, reply NO '
        "(unanswered, it lapses after {window}).",
        "code": "(match code: {code} — no need to type it)",
        "approve_web": "Approve or refuse on the SciTeX page (logged in): {url}\n"
        "Do not reply to this mail. Unanswered, it lapses after {window}.",
        "approve_web_or_mail": "Approve or refuse on the SciTeX page (logged in): "
        "{url}\n"
        "If the page does not open, reply with just the 6 digits from your "
        "authenticator app, or NO to refuse. Unanswered, it lapses after {window}.",
    },
    # A label, then its value on a line of its own: read on a phone. The keeper's
    # own facts come first, the agent's words after them, marked as such.
    "ja": {
        # No spaces: header folding doubles one between Latin and Japanese.
        "title": "鍵の承認：{agent}へ{ttl}（{name}）",
        "question": "貸し出し: 次の鍵を貸してよいですか？\n\n"
        "- だれに\n    {agent} ({host})\n"
        "- どの鍵\n    {name}\n"
        "- いつまで\n    承認から {ttl}",
        "question_use": "使用のみ: 次の鍵を使わせてよいですか？"
        "（鍵そのものは渡しません）\n\n"
        "- だれに\n    {agent} ({host})\n"
        "- どの鍵\n    {name}\n"
        "- いつまで\n    承認から {ttl}",
        "question_both": "貸し出し: 次の鍵を貸してよいですか？"
        "（キーパー経由の使用も可）\n\n"
        "- だれに\n    {agent} ({host})\n"
        "- どの鍵\n    {name}\n"
        "- いつまで\n    承認から {ttl}",
        "use": "- 許される使い方\n    {use}",
        "reason": "- 依頼した AI の説明\n    「{reason}」",
        "approve_totp": "\n【承認】認証アプリの keeper 用の 6 桁だけを返信\n"
        "【拒否】NO と返信（心当たりがないときも）\n\n"
        "{window}以内に返信がなければ、貸しません。",
        "approve": "\n【承認】「OK {code}」と返信\n"
        "【拒否】NO と返信（心当たりがないときも）\n\n"
        "{window}以内に返信がなければ、貸しません。",
        "code": "（照合コード: {code} — 入力不要）",
        "approve_web": "\n【承認・拒否】このページで（要ログイン）\n"
        "{url}\n\n"
        "心当たりがなければ、ページで拒否してください。"
        "このメールへの返信は不要です。\n"
        "{window}以内に承認がなければ、貸しません。",
        "approve_web_or_mail": "\n【承認・拒否】このページで（要ログイン）\n"
        "{url}\n\n"
        "【ページが開かないとき】このメールに返信\n"
        "- 承認\n    認証アプリの keeper 用の 6 桁だけ\n"
        "- 拒否\n    NO（心当たりがないときも）\n\n"
        "{window}以内に承認がなければ、貸しません。",
    },
}


#: The mail shows this much of the agent's reason; the grant keeps all of it.
REASON_SHOWN = 80
_LINK = re.compile(r"[!-~]*://[!-~]*")
#: ``host.name`` without a scheme: mail apps turn it into a link by themselves.
#: Letters of any script count; ``0.10.3`` and ``1.5`` stay as they are.
_DOTTED = re.compile(r"(?<=\w)\.(?=[^\W\d]{2})")
#: Full-width marks of ordinary Japanese text; everything else full-width
#: is folded first, so that a full-width URL is seen as one.
_KEPT_WIDE = "（）！？，～"
#: Blank but wide, and not in category C or a space: they push text to the
#: start of the next line on a phone.
_BLANK = "\u115f\u1160\u2800\u3164\uffa0"
_MARKS_PER_LETTER = 2
#: Signs the keeper's own lines are built with never come from a requester.
_OWN_SIGNS = str.maketrans(
    {
        **dict.fromkeys('「」『』"', "'"),
        **dict.fromkeys("【〖", "["),
        **dict.fromkeys("】〗", "]"),
        **dict.fromkeys("・•·‧∙●■◆‣◦▪", "/"),
    }
)
#: A dash that does not join two words could start a line like ``- どの鍵``.
_LOOSE_DASH = re.compile(r"(?<!\w)[-‐-―−ー]+|[-‐-―−]+(?!\w)")


def _no_host(text: str) -> str:
    return _DOTTED.sub("[.]", text)


def shown_reason(reason: str, link: str = "(link removed)") -> str:
    """The agent's reason as the mail shows it: one short line, no links.

    It is the only sentence in the mail that the requester writes. It must
    not look like a line of the keeper's own, bring a second link, or change
    the direction or visibility of what follows."""
    folded = "".join(
        c if c in _KEPT_WIDE else unicodedata.normalize("NFKC", c) for c in str(reason)
    )
    kept, marks = [], 0
    for c in folded:
        category = unicodedata.category(c)
        if c.isspace():
            c = " "
        elif category.startswith("C") or c in _BLANK:
            continue
        marks = marks + 1 if category in ("Mn", "Me") else 0
        if marks <= _MARKS_PER_LETTER:
            kept.append(c)
    # The signs first: "・・" must not become the "//" of a link afterwards.
    text = _LOOSE_DASH.sub("/", "".join(kept).translate(_OWN_SIGNS))
    text = " ".join(_no_host(_LINK.sub(link, text)).split())
    return text if len(text) <= REASON_SHOWN else text[: REASON_SHOWN - 1] + "…"


def question_key(ask: Ask, fields: dict) -> str:
    if not fields["use"]:
        return "question"
    return "question_both" if getattr(ask, "releasable", True) else "question_use"


def question_fields(ask: Ask, language: str) -> dict:
    """The question's variable parts, as the text and the picture show them."""

    def span(seconds: int) -> str:
        text = format_ttl(seconds)
        if language != "ja":
            return text
        return text[:-1] + {"s": "秒", "m": "分", "h": "時間"}[text[-1]]

    return {
        "name": ask.name[:-4] if ask.name.endswith(".gpg") else ask.name,
        "agent": _no_host(ask.agent),  # a label the requester chose
        "ttl": span(ask.ttl_s),
        "code": show_code(ask.code),
        "reason": shown_reason(
            ask.reason, "（リンク省略）" if language == "ja" else "(link removed)"
        ),
        "host": ask.host,
        "window": span(ask.answer_within_s),
        "use": getattr(ask, "use", ""),
    }


def compose(
    ask: Ask, language: str, approve_url: str = "", mail_replies: bool = False
) -> "tuple[str, str]":
    """(title, body) of the question, short and read on a phone. Who asks,
    which secret and for how long (and whether the value is released), the
    agent's reason marked as its words (``shown_reason``), how to answer.
    The request code is only a last line for older replies: a threaded
    reply does not need it (``_grant_factor``).

    With ``approve_url`` the mail is a notice: the link to the console page
    instead of reply instructions, and no code of any kind. With
    ``mail_replies`` as well, it also says that six digits by reply work: a
    mail that is read for answers must not tell him not to answer."""
    words = TEXT[language]
    fields = question_fields(ask, language)
    totp = "totp" in ask.factors
    head = [
        words[question_key(ask, fields)].format(**fields),
        *([words["use"].format(**fields)] if fields["use"] else []),
        words["reason"].format(**fields),
    ]
    if approve_url:
        key = "approve_web_or_mail" if mail_replies and totp else "approve_web"
        tail = [words[key].format(url=approve_url, window=fields["window"])]
    else:
        tail = [
            words["approve_totp" if totp else "approve"].format(**fields),
            *([words["code"].format(**fields)] if totp else []),
        ]
    return words["title"].format(**fields), "\n".join(head + tail) + "\n"


#: Where a new line starts on the screen. The opening tag counts too: some apps
#: put the quoted mail right behind the answer (``NO<blockquote>``).
_NEW_LINE = re.compile(
    r"(?i)<br\b[^>]*>|</?(?:address|article|blockquote|body|center|div|dl|fieldset|"
    r"footer|form|h[1-6]|header|hr|html|li|main|ol|p|pre|section|table|tr|ul)\b[^>]*>"
)


def plain_text(message) -> str:
    """The reply's text: its text/plain part, else its HTML without tags."""
    part = message.get_body(preferencelist=("plain", "html"))
    if part is None:
        return ""
    try:
        text = part.get_content()
    except (LookupError, ValueError):
        return ""
    if part.get_content_type() == "text/html":
        text = re.sub(r"(?is)<(script|style).*?</\1>", "", text)
        text = _NEW_LINE.sub("\n", text)
        text = re.sub(r"<[^>]+>", "", text).lstrip()
    return text.replace("\r\n", "\n")


__all__ = ["TEXT", "compose", "plain_text", "question_fields", "question_key"]

# EOF
