#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_mail_html.py

"""The keeper's question as a picture: who gets which key for how long.

The operator reads it on a phone. One large sentence, three icons with their
meaning in words under each (an app may show no pictures, and an agent may be
named like a key), how to answer, and a small last line. The host stands right
under the agent's name: it is what the keeper knows itself, the name is only
what the requester says. It is the HTML part of a mail
whose plain text (``_grant_mail_text``) says the same in full, so nothing is
known only from the picture: an app that shows no pictures still shows every
word here, and an app that shows no HTML shows the text.

Only the keeper's own words are markup. Everything a requester chose (agent
label, reason) passes the same filter as in the text and is then escaped.
Nothing is loaded from the network: the icons travel inside the mail.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

from ._grant_channel import Ask
from ._grant_mail_text import question_fields, question_key

INK, PALE, GREEN, RED = "#1a2a40", "#eef2f6", "#1b6e3c", "#a32020"

#: Read at import: an installation without them shows when the keeper starts,
#: not when a question has to be sent.
ICONS = {
    name: (Path(__file__).parent / "_mail_icons" / f"{name}.png").read_bytes()
    for name in ("agent", "key", "clock")
}

WORDS = {
    "en": {
        "brand": "SciTeX&nbsp; Key approval",
        "question": "Release this key?",
        "question_use": "Let it use this key?<br>(the key itself is not released)",
        "question_both": "Release this key?<br>(may also be used through the keeper)",
        "who": "Who",
        "which": "Which key",
        "long": "For how long",
        "host": "on host {host}",
        "reason": "Agent's words: ",
        "yes": "Approve",
        "no": "Refuse",
        "page": "Open the page (logged in)",
        "yes_totp": "Reply with just the 6 digits<br>from your authenticator app",
        "yes_code": "Reply &quot;OK {code}&quot;",
        "no_reply": "Reply NO<br>(also when you did not expect this)",
        "no_page": "Refuse on the page<br>(also when you did not expect this)",
        "else": "If the page does not open: reply with just the 6 digits from your "
        "authenticator app, or NO.",
        "use": "Allowed use: {use}",
        "last": "Unanswered, it lapses after {window}.",
    },
    "ja": {
        "brand": "SciTeX&nbsp; 鍵の承認",
        "question": "この鍵を貸してよいですか？",
        "question_use": "この鍵を使わせてよいですか？<br>（鍵そのものは渡しません）",
        "question_both": "この鍵を貸してよいですか？<br>（キーパー経由の使用も可）",
        "who": "だれに",
        "which": "どの鍵",
        "long": "いつまで",
        "host": "計算機: {host}",
        "reason": "依頼した AI の説明: ",
        "yes": "承認",
        "no": "拒否",
        "page": "ページを開く（要ログイン）",
        "yes_totp": "認証アプリの keeper 用の<br>6 桁だけを返信",
        "yes_code": "「OK {code}」と返信",
        "no_reply": "NO と返信<br>（心当たりがないときも）",
        "no_page": "ページで拒否<br>（心当たりがないときも）",
        "else": "ページが開かないとき: 認証アプリの keeper 用の 6 桁だけを返信。"
        "拒否は NO。",
        "use": "許される使い方: {use}",
        "last": "{window}以内に承認がなければ、貸しません。",
    },
}


def _cell(icon: str, label: str, text: str, below: str = "") -> str:
    under = f'<br><span style="font-size:14px">{below}</span>' if below else ""
    return (
        '<td width="33%" align="center" valign="top" style="padding:12px 4px;'
        'word-break:break-word">'
        f'<img src="cid:{icon}" alt="" width="48" height="48"><br>'
        f'<span style="font-size:14px;color:#4a5866">{label}</span><br>'
        f'<b style="font-size:17px">{text}</b>{under}</td>'
    )


def _answer(colour: str, label: str, text: str) -> str:
    return (
        f'<tr><td width="72" align="center" bgcolor="{colour}" style="color:#ffffff;'
        f'font-size:17px;font-weight:bold;padding:12px 4px">{label}</td>'
        f'<td bgcolor="{PALE}" style="font-size:17px;padding:12px">{text}</td></tr>'
        '<tr><td colspan="2" height="8"></td></tr>'
    )


def compose_html(
    ask: Ask, language: str, approve_url: str = "", mail_replies: bool = False
) -> str:
    """The HTML part for the same question and options as ``compose``."""
    words = WORDS[language]
    fields = {k: escape(str(v)) for k, v in question_fields(ask, language).items()}
    totp = "totp" in ask.factors
    small = []
    if approve_url:
        yes = (
            f'<a href="{escape(approve_url)}" style="color:{INK};font-weight:bold">'
            f"{words['page']}</a>"
        )
        no = words["no_page"]
        if mail_replies and totp:
            small.append(words["else"])
    else:
        yes = words["yes_totp" if totp else "yes_code"].format(**fields)
        no = words["no_reply"]
    if fields["use"]:
        small.append(words["use"].format(**fields))
    small.append(words["last"].format(**fields))
    cells = (
        _cell(
            "agent", words["who"], fields["agent"], words["host"].format(**fields)
        )
        + _cell("key", words["which"], fields["name"])
        + _cell("clock", words["long"], fields["ttl"])
    )
    return (
        f'<!DOCTYPE html><html lang="{language}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width"></head>'
        f'<body style="margin:0;color:{INK};font-family:sans-serif">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        f'bgcolor="#ffffff" style="max-width:480px;color:{INK}">'
        f'<tr><td bgcolor="{INK}" style="color:#ffffff;font-size:15px;'
        f'font-weight:bold;padding:10px 16px">{words["brand"]}</td></tr>'
        '<tr><td style="font-size:21px;font-weight:bold;line-height:1.4;'
        f'padding:16px 16px 4px">{words[question_key(ask, fields)]}</td></tr>'
        '<tr><td style="padding:0 12px"><table role="presentation" width="100%" '
        f'cellpadding="0" cellspacing="0"><tr>{cells}</tr></table></td></tr>'
        f'<tr><td style="font-size:15px;padding:4px 16px 14px">{words["reason"]}'
        f"<br>&#12300;{fields['reason']}&#12301;</td></tr>"
        '<tr><td style="padding:0 16px"><table role="presentation" width="100%" '
        'cellpadding="0" cellspacing="0">'
        f"{_answer(GREEN, words['yes'], yes)}{_answer(RED, words['no'], no)}"
        "</table></td></tr>"
        '<tr><td style="font-size:13px;color:#4a5866;line-height:1.5;'
        f'padding:6px 16px 16px">{"<br>".join(small)}</td></tr>'
        "</table></body></html>\n"
    )


__all__ = ["ICONS", "compose_html"]

# EOF
