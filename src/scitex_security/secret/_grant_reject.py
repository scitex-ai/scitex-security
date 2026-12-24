#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_reject.py

"""Fail loud to the operator: say at once why his answer did not count.

When a VERIFIED reply of the operator approves nothing because a factor
refused it (a wrong or used authenticator code, a reply to another
request's mail, a locked authenticator, a first line that is neither six
digits nor NO), or because it came after the request had lapsed, the
keeper sends him ONE short mail through the same channel, in the thread
of his reply: what went wrong in plain words, what to send instead, and
until when. Nothing he typed is repeated in it.

* At most one such mail per grant per :data:`REJECT_EVERY_S`; a refusal
  inside that time is still noted on the grant (the agent sees it).
* The mail's own reference is kept on the grant (``Grant.thread_refs``):
  his new six digits in reply to it count like a reply to the question.
* A channel without ``reject`` (the command channel, plug-ins) sends no
  notice; the refusal is still noted on the grant. A failed notice never
  stops the keeper.

Unverified replies get no mail: anyone can write one, and a mail back
would let a stranger make the keeper write to the operator.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Iterable, Tuple

from ._common import SecretError
from ._grant_model import ANSWER_GRACE_S, Grant

#: One "could not approve" mail per grant per this many seconds.
REJECT_EVERY_S = 300

#: (substring of a factor's English reason, key) -- first match wins.
_KINDS = (
    ("already used", "used"),
    ("wrong or expired", "stale"),
    ("try again later", "cooling"),
    ("unlocks it on the keeper", "locked"),
    ("no authenticator", "unenrolled"),
    ("another request", "other_thread"),
    ("wrong code", "wrong_code"),
)

TEXT = {
    "ja": {
        "head": "承認できませんでした：",
        "used": "認証アプリの 6 桁が既に使われた数字か、それより前の数字です。",
        "stale": "認証アプリの 6 桁が違うか、古すぎます（{age}以上前の数字）。",
        "cooling": "認証アプリの 6 桁を何度も間違えたため、10 分間は受け付けません。",
        "locked": "認証アプリの 6 桁を間違えすぎたため、ロックしました"
        "（キーパーで scitex-security secret enroll-totp --unlock）。",
        "unenrolled": "キーパーに認証アプリが登録されていません。",
        "other_thread": "別の依頼のメールへの返信でした。",
        "wrong_code": "返信の照合コードがこの依頼のものではありません。",
        "unreadable": "1 行目が 6 桁の数字でも NO でもありません。",
        "late": "返信が届いたのは期限（{deadline}）の後でした。",
        "too_many": "間違いが続いたため、この依頼は閉じました。",
        "retry": "新しい 6 桁だけをこのメールに返信してください（{until} まで有効）。",
        "retry_later": "10 分たってから、新しい 6 桁だけをこのメールに返信してください"
        "（{until} まで有効）。",
        "closed": "この依頼は終わりました。必要ならエージェントがもう一度依頼します。",
    },
    "en": {
        "head": "Not approved: ",
        "used": "the authenticator code was already used (or older than one used). ",
        "stale": "the authenticator code is wrong or too old (over {age}). ",
        "cooling": "too many wrong authenticator codes: none taken for 10 minutes. ",
        "locked": "the authenticator is locked after too many wrong codes "
        "(on the keeper: scitex-security secret enroll-totp --unlock). ",
        "unenrolled": "no authenticator is enrolled on the keeper. ",
        "other_thread": "that was a reply to another request's mail. ",
        "wrong_code": "the request code in the reply is not this request's. ",
        "unreadable": "the first line is neither the 6 digits nor NO. ",
        "late": "the reply came after the deadline ({deadline}). ",
        "too_many": "too many wrong answers: this request is closed. ",
        "retry": "Reply to THIS mail with just new 6 digits (valid until {until}).",
        "retry_later": "Wait 10 minutes, then reply to THIS mail with just new "
        "6 digits (valid until {until}).",
        "closed": "This request is over; the agent will ask again if needed.",
    },
}


def kinds(refused: Iterable[Tuple[str, object]]) -> list:
    """The message keys for the refusing factors, in their order."""
    out = []
    for _name, verdict in refused:
        why = str(getattr(verdict, "reason", verdict))
        key = next((k for text, k in _KINDS if text in why), None)
        out.append(key or "plain:" + re.sub(r"\d{6}", "******", why))
    return list(dict.fromkeys(out))


def _when(ts: float, zone: str) -> str:
    try:
        from zoneinfo import ZoneInfo

        tz = ZoneInfo(zone)
    except Exception:  # unknown zone or no tz database: say UTC
        tz = dt.timezone.utc
    return dt.datetime.fromtimestamp(ts, tz).strftime("%m/%d %H:%M %Z")


def compose(
    grant: Grant,
    keys: list,
    *,
    final: bool,
    language: str,
    zone: str,
    age: str = "5 分",
) -> str:
    """The notice: one line of reasons, one line of what to do."""
    words = TEXT.get(language, TEXT["ja"])
    fields = {
        "age": age,
        "deadline": _when(grant.ask_deadline, zone),
        "until": _when(grant.ask_deadline + ANSWER_GRACE_S, zone),
    }
    reasons = "".join(
        k[6:] + " " if k.startswith("plain:") else words[k].format(**fields)
        for k in keys
    ).strip()
    if final:
        action = words["closed"]
    elif "cooling" in keys:
        action = words["retry_later"]
    else:
        action = words["retry"]
    return words["head"] + reasons + "\n" + action.format(**fields)


def _age(engine, language: str) -> str:
    seconds = int(getattr(engine.settings, "totp_max_age_s", 300))
    minutes = max(1, seconds // 60)
    return f"{minutes} 分" if language == "ja" else f"{minutes} min"


def reject(
    engine, grant: Grant, reply, keys: list, now: float, final: bool = False
) -> bool:
    """Tell the operator why ``reply`` did not count; True when sent.

    Call with the state lock held; saves ``grant``.
    """
    channel = engine.channel
    send = getattr(channel, "reject", None)
    if send is None:
        return False
    if grant.rejected_at is not None and now - grant.rejected_at < REJECT_EVERY_S:
        engine.state.audit(
            "rejection-suppressed", now, grant=grant, reply_id=reply.reply_id
        )
        return False
    language = str(getattr(channel, "language", "ja") or "ja")
    zone = str(engine.settings.channel_options.get("timezone") or "Asia/Tokyo")
    text = compose(
        grant,
        keys,
        final=final,
        language=language,
        zone=zone,
        age=_age(engine, language),
    )
    grant.rejected_at = now
    try:
        ref = send(grant, reply, text)
        if isinstance(ref, str) and ref and ref not in grant.thread_refs:
            grant.thread_refs.append(ref)
            del grant.thread_refs[:-10]
    except SecretError as exc:
        grant.note(now, "notice-failed", exc.message)
        engine.state.save(grant)
        engine.state.audit("rejection-failed", now, grant=grant, reason=exc.message)
        return False
    grant.note(now, "operator-told", "the operator was mailed why it did not count")
    engine.state.save(grant)
    engine.state.audit(
        "rejection-sent", now, grant=grant, reply_id=reply.reply_id, kinds=keys
    )
    return True


__all__ = ["REJECT_EVERY_S", "TEXT", "compose", "kinds", "reject"]

# EOF
