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
    "ja": {
        "title": "承認? {name} → {agent} ({ttl})",
        "question": "貸し出し: {agent}（{host}）が秘密「{name}」を {ttl} "
        "受け取りたいと依頼しています。",
        "question_use": "使用のみ: {agent}（{host}）が秘密「{name}」を {ttl} "
        "使いたいと依頼しています（値は渡しません）。",
        "question_both": "貸し出し: {agent}（{host}）が秘密「{name}」を {ttl} "
        "受け取りたいと依頼しています（キーパー経由の使用も可）。",
        "use": "許される使い方: {use}",
        "reason": "エージェントの言葉: 「{reason}」",
        "approve_totp": "承認するなら、認証アプリの 6 桁だけを返信してください。"
        "拒否は NO（返信しなければ {window} 後に失効）",
        "approve": "承認するなら「OK {code}」と返信してください。"
        "拒否は NO（返信しなければ {window} 後に失効）",
        "code": "（照合コード: {code} — 入力不要）",
        "approve_web": "承認・拒否は SciTeX のページで（ログインして）: {url}\n"
        "このメールへの返信は不要です。{window} 後に失効します。",
        "approve_web_or_mail": "承認・拒否は SciTeX のページで（ログインして）: "
        "{url}\n"
        "ページが開かないときは、認証アプリの 6 桁だけを返信しても承認できます。"
        "拒否は NO（返信しなければ {window} 後に失効）",
    },
}


def _question_key(ask: Ask, fields: dict) -> str:
    if not fields["use"]:
        return "question"
    return "question_both" if getattr(ask, "releasable", True) else "question_use"


def compose(
    ask: Ask, language: str, approve_url: str = "", mail_replies: bool = False
) -> "tuple[str, str]":
    """(title, body) of the question: at most five short lines, read on a
    phone. Who asks, which secret and for how long (and whether the value
    is released), the agent's reason marked as its words, how to answer.
    The request code is only a last line for older replies: a threaded
    reply does not need it (``_grant_factor``).

    With ``approve_url`` the mail is a notice: the link to the console page
    instead of reply instructions, and no code of any kind. With
    ``mail_replies`` as well, it also says that six digits by reply work: a
    mail that is read for answers must not tell him not to answer."""
    words = TEXT[language]

    def span(seconds: int) -> str:
        text = format_ttl(seconds)
        if language != "ja":
            return text
        return text[:-1] + {"s": "秒", "m": "分", "h": "時間"}[text[-1]]

    fields = {
        "name": ask.name[:-4] if ask.name.endswith(".gpg") else ask.name,
        "agent": ask.agent,
        "ttl": span(ask.ttl_s),
        "code": show_code(ask.code),
        "reason": ask.reason,
        "host": ask.host,
        "window": span(ask.answer_within_s),
        "use": getattr(ask, "use", ""),
    }
    totp = "totp" in ask.factors
    head = [
        words[_question_key(ask, fields)].format(**fields),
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
        text = re.sub(r"(?i)<br\s*/?>|</(p|div|li|tr)>", "\n", text)
        text = re.sub(r"<[^>]+>", "", text)
    return text.replace("\r\n", "\n")


__all__ = ["TEXT", "compose", "plain_text"]

# EOF
