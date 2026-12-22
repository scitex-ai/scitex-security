#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_mail.py

"""The ``mail`` approval channel: the keeper asks and reads by itself.

For a keeper that runs apart from the agents it serves. It sends the
question from a mailbox only the keeper uses (SMTP) and reads the answers
from that same mailbox (IMAP, read-only), so no agent stands between the
keeper and the operator: an agent cannot reword the question, and cannot
report an answer that was never given. Standard library only; any provider
with IMAP and SMTP over TLS works.

    secret_grants:
      channel: mail
      channel_options:
        address: keeper@example.org        # the keeper's own mailbox
        operator: operator@example.org     # the one person who may answer
        password_file: ~/.scitex/security/mail-password   # 0600, typed in by hand
        smtp: {host: smtp.example.org, port: 465, security: ssl}      # or 587 / starttls
        imap: {host: imap.example.org, port: 993}
        username: keeper@example.org       # default: address
        language: ja                       # (default) or en
        subject: "[SciTeX keeper] {title}"  # default
        authserv_id: mx.example.org        # optional: who must have judged the mail
        trust_authentication_results: false   # see below

A reply is ``verified`` when ALL of these hold:

* it has exactly one From address, the operator's, and is addressed to the
  keeper's mailbox;
* its ``In-Reply-To`` / ``References`` name the Message-ID of a question
  this keeper sent (kept in ``<state>/mail-sent.json``); a matching
  subject is not enough.

That is all mail can show, and it is NOT proof of who wrote the reply: a
From line and a thread reference can be forged, and so can an
``Authentication-Results`` header on a provider that neither writes its
own nor removes the sender's. This channel is therefore only usable
together with the ``totp`` approval factor: the keeper refuses to start it
otherwise (``channel_for``), whatever the other settings say. The
authenticator code is the proof; mail is the carrier.

The thread also binds: a VERIFIED reply naming the Message-ID of a grant's
question (random, made here, kept on the grant) answers that grant, so the
operator replies with his authenticator's six digits alone
(``binds_replies``; the ``code`` factor in ``_grant_factor``). The request
code stays in the question's last line for replies that still type it.

``Authentication-Results`` is ignored unless ``authserv_id`` names the
receiving server AND ``trust_authentication_results: true`` states that
this server writes the header itself and strips forged ones. Then the
topmost header must come from that server, contain no "fail" at all, and
show dkim=pass or dmarc=pass.

Answers are looked up by the Message-IDs of the keeper's own open
questions, oldest first; other mail is never read. More than 50 answers to
open questions is an error, not a truncation. The mailbox is opened
read-only and fetched with ``BODY.PEEK``: no flag changes, nothing is
moved or deleted. The password is read from ``password_file`` at each use
and never logged.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import imaplib
import json
import os
import re
import secrets as _secrets
import smtplib
import ssl
import stat
import time
from email.message import EmailMessage
from pathlib import Path
from typing import List, Mapping, Optional

from ._grant_channel import Ask, ChannelError, Reply
from ._grant_model import format_ttl, show_code

MAX_MESSAGE_BYTES = 1024 * 1024
MAX_MESSAGES = 50
MAX_SENT = 500
LOCAL_HOSTS = ("127.0.0.1", "::1", "localhost")
_MSGID = re.compile(r"<[^<>\s]+>")
_VERDICT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)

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
    },
}


def _need(options: Mapping, key: str) -> str:
    value = options.get(key)
    if not value:
        raise ChannelError(f"the mail channel needs channel_options.{key}")
    return str(value)


def _server(options: Mapping, key: str, port: int) -> "tuple[str, int, str]":
    section = options.get(key)
    if not isinstance(section, Mapping) or not section.get("host"):
        raise ChannelError(f"the mail channel needs channel_options.{key}.host")
    host = str(section["host"])
    security = str(section.get("security") or "ssl").lower()
    if security not in ("ssl", "starttls", "none"):
        raise ChannelError(f"channel_options.{key}.security: use ssl or starttls")
    if security == "none" and host not in LOCAL_HOSTS:
        # Unencrypted mail would send the mailbox password in the clear.
        raise ChannelError(
            f"channel_options.{key}.security: none is only allowed for localhost"
        )
    return host, int(section.get("port") or port), security


def _question_key(ask: Ask, fields: dict) -> str:
    if not fields["use"]:
        return "question"
    return "question_both" if getattr(ask, "releasable", True) else "question_use"


def compose(ask: Ask, language: str) -> "tuple[str, str]":
    """(title, body) of the question: at most five short lines, read on a
    phone. Who asks, which secret and for how long (and whether the value
    is released), the agent's reason marked as its words, how to answer.
    The request code is only a last line for older replies: a threaded
    reply does not need it (``_grant_factor``)."""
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
    lines = [
        words[_question_key(ask, fields)].format(**fields),
        *([words["use"].format(**fields)] if fields["use"] else []),
        words["reason"].format(**fields),
        words["approve_totp" if totp else "approve"].format(**fields),
        *([words["code"].format(**fields)] if totp else []),
    ]
    return words["title"].format(**fields), "\n".join(lines) + "\n"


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


class MailChannel:
    """Ask by SMTP, read answers by IMAP, from the keeper's own mailbox."""

    #: Mail cannot prove who answered; the engine refuses this channel
    #: without the authenticator factor.
    requires_factors = ("totp",)
    #: A verified reply threaded to a question's Message-ID is bound to that
    #: question's grant: the operator types only his authenticator code.
    binds_replies = True

    def __init__(self, options: Mapping):
        self.address = _need(options, "address").lower()
        self.operator = _need(options, "operator").lower()
        self.username = str(options.get("username") or self.address)
        self.password_file = Path(_need(options, "password_file")).expanduser()
        self.smtp = _server(options, "smtp", 465)
        self.imap = _server(options, "imap", 993)
        if self.imap[2] == "starttls":
            raise ChannelError("channel_options.imap.security: use ssl (port 993)")
        self.language = str(options.get("language") or "ja")
        if self.language not in TEXT:
            raise ChannelError("channel_options.language: use en or ja")
        self.subject = str(options.get("subject") or "[SciTeX keeper] {title}")
        self.authserv_id = str(options.get("authserv_id") or "").lower()
        self.trust_results = options.get("trust_authentication_results") is True
        if self.trust_results and not self.authserv_id:
            raise ChannelError(
                "channel_options.trust_authentication_results needs authserv_id: "
                "name the server whose verdict is trusted"
            )
        self.sent_path = Path(_need(options, "state_dir")) / "mail-sent.json"
        self.timeout = float(options.get("timeout", 60.0))

    # ----------------------------------------------------------- credentials
    def _password(self) -> str:
        try:
            st = self.password_file.stat()
        except OSError:
            raise ChannelError(
                f"mail channel: password file {self.password_file} is missing"
            ) from None
        if stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.getuid():
            raise ChannelError(
                f"mail channel: REFUSING {self.password_file}: it must be "
                "owned by the keeper and mode 0600"
            )
        value = self.password_file.read_text(encoding="utf-8").strip("\r\n")
        if not value:
            raise ChannelError("mail channel: the password file is empty")
        return value

    # ------------------------------------------------------------ sent index
    def _sent(self) -> dict:
        """Message-ID -> {"event": ..., "at": epoch} of questions we sent."""
        try:
            return json.loads(self.sent_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except ValueError:
            raise ChannelError(f"mail channel: unreadable {self.sent_path}") from None

    def _remember(self, message_id: str, event_id: str) -> None:
        sent = self._sent()
        sent[message_id] = {"event": event_id, "at": time.time()}
        for old in list(sent)[: max(0, len(sent) - MAX_SENT)]:
            del sent[old]
        tmp = self.sent_path.with_name(self.sent_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(sent, fh)
        os.replace(tmp, self.sent_path)

    # ------------------------------------------------------------------ smtp
    def _smtp(self):
        """A logged-in SMTP connection (TLS checked against the system CAs)."""
        host, port, security = self.smtp
        password = self._password()
        if security == "ssl":
            client = smtplib.SMTP_SSL(
                host, port, timeout=self.timeout, context=ssl.create_default_context()
            )
        else:
            client = smtplib.SMTP(host, port, timeout=self.timeout)
        try:
            if security == "starttls":
                client.starttls(context=ssl.create_default_context())
            client.login(self.username, password)
        except BaseException:
            client.close()
            raise
        return client

    def _send(self, subject: str, body: str, what: str, **thread: str) -> str:
        message = EmailMessage()
        for header, value in thread.items():  # In_Reply_To, References
            if value:
                message[header.replace("_", "-")] = value
        message["From"] = self.address
        message["To"] = self.operator
        message["Subject"] = subject
        message["Date"] = email.utils.formatdate(localtime=False)
        # Random from the OS, not make_msgid's ``random``: a reply naming it
        # is bound to this question (see binds_replies).
        domain = self.address.rsplit("@", 1)[-1]
        message_id = f"<keeper.{_secrets.token_urlsafe(24)}@{domain}>"
        message["Message-ID"] = message_id
        message["Auto-Submitted"] = "auto-generated"
        message.set_content(body)
        try:
            with self._smtp() as client:
                refused = client.send_message(message)
        except (smtplib.SMTPException, OSError) as exc:
            raise ChannelError(
                f"mail channel: the {what} was not sent ({type(exc).__name__})"
            ) from None
        if refused:
            raise ChannelError(
                "mail channel: the server refused the operator's address"
            )
        return message_id

    # ------------------------------------------------------------------- ask
    def ask(self, ask: Ask) -> str:
        """Mail the question; return its Message-ID (kept on the grant)."""
        title, body = compose(ask, self.language)
        subject = self.subject.format(title=title, agent=ask.agent)
        message_id = self._send(subject, body, "question")
        # Recorded only after the server took it: the id is what makes a
        # later reply count.
        self._remember(message_id, ask.event_id)
        return message_id

    def alert(self, text: str) -> None:
        """Tell the operator something he must know (a locked factor)."""
        self._send(f"[scitex-security] ALERT: {text[:120]}", text + "\n", "alert")

    def reject(self, grant, reply, text: str) -> str:
        """Tell the operator, in the thread of his reply, that it did not
        count (``_grant_reject``); return the mail's Message-ID. A reply to
        THIS mail is bound to ``grant`` like a reply to its question."""
        name = grant.name[:-4] if grant.name.endswith(".gpg") else grant.name
        ttl = format_ttl(grant.ttl_s)
        if self.language == "ja":  # as the question's subject said it
            ttl = ttl[:-1] + {"s": "秒", "m": "分", "h": "時間"}[ttl[-1]]
        title = TEXT[self.language]["title"].format(
            name=name, agent=grant.agent, ttl=ttl
        )
        refs = " ".join(r for r in (grant.question_ref, reply.message_id) if r)
        message_id = self._send(
            "Re: " + self.subject.format(title=title, agent=grant.agent),
            text + "\n",
            "rejection notice",
            In_Reply_To=reply.message_id or grant.question_ref,
            References=refs,
        )
        self._remember(message_id, grant.event_id)
        return message_id

    def check(self) -> None:
        """Log in to both servers (and out again), so wrong settings or a
        wrong password show before a request depends on them."""
        try:
            self._smtp().quit()
        except (smtplib.SMTPException, OSError) as exc:
            raise ChannelError(
                f"mail channel: SMTP login failed ({type(exc).__name__})"
            ) from None
        self._imap_do(lambda client, validity: None)

    # --------------------------------------------------------------- replies
    def _judge(self, message, sent: Mapping) -> "Optional[tuple[str, bool, str]]":
        """(event id, verified, Message-ID answered) for a message that
        answers one of our questions; None for anything else."""
        refs = _MSGID.findall(
            " ".join(str(message.get(h, "")) for h in ("In-Reply-To", "References"))
        )
        ref = next((r for r in reversed(refs) if r in sent), None)
        if ref is None:
            return None
        event = sent[ref]["event"]
        senders = {
            a.lower()
            for _, a in email.utils.getaddresses(message.get_all("From", []))
            if a
        }
        to = {
            a.lower()
            for h in ("To", "Cc")
            for _, a in email.utils.getaddresses(message.get_all(h, []))
            if a
        }
        verified = senders == {self.operator} and self.address in to
        if verified and self.trust_results:
            # Only where the operator has said the named server writes this
            # header itself and removes any the sender wrote.
            results = message.get_all("Authentication-Results", [])
            top = str(results[0]) if results else ""
            verdicts = [
                (m.group(1).lower(), m.group(2).lower()) for m in _VERDICT.finditer(top)
            ]
            verified = (
                top.split(";", 1)[0].strip().lower().split()[:1] == [self.authserv_id]
                and all(v != "fail" for _, v in verdicts)
                and any(k in ("dkim", "dmarc") and v == "pass" for k, v in verdicts)
            )
        return event, verified, ref

    def _imap_do(self, work):
        """Run ``work(client, uidvalidity)`` on the read-only INBOX."""
        password = self._password()
        host, port, security = self.imap
        try:
            if security == "none":
                client = imaplib.IMAP4(host, port, timeout=self.timeout)
            else:
                client = imaplib.IMAP4_SSL(
                    host,
                    port,
                    ssl_context=ssl.create_default_context(),
                    timeout=self.timeout,
                )
            try:
                client.login(self.username, password)
                status, _ = client.select("INBOX", readonly=True)
                if status != "OK":
                    raise ChannelError("mail channel: cannot open INBOX")
                validity = (client.response("UIDVALIDITY")[1] or [b"0"])[0] or b"0"
                return work(client, validity.decode())
            finally:
                try:
                    client.logout()
                except (imaplib.IMAP4.error, OSError):
                    pass
        except (imaplib.IMAP4.error, OSError) as exc:
            raise ChannelError(
                f"mail channel: the mailbox could not be read ({type(exc).__name__})"
            ) from None

    def replies(self, since: float) -> List[Reply]:
        sent = self._sent()
        # Only questions that can still be open: those sent since ``since``
        # (with a day of slack for clocks).
        asked = [mid for mid, row in sent.items() if row["at"] >= since - 86400]
        if not asked:
            return []

        def work(client, validity: str) -> List[Reply]:
            # Look for answers to OUR Message-IDs, not for mail "from the
            # operator": a flood of other mail under his name cannot push
            # the real answer out of view.
            uids = set()
            for mid in asked:
                for header in ("In-Reply-To", "References"):
                    status, data = client.uid(
                        "SEARCH", None, "HEADER", header, f'"{mid}"'
                    )
                    if status != "OK":
                        raise ChannelError("mail channel: the mailbox search failed")
                    uids.update(int(u) for u in (data[0] or b"").split())
            if len(uids) > MAX_MESSAGES:
                # Nothing is silently dropped: too many answers to one
                # question is itself the signal.
                raise ChannelError(
                    f"mail channel: {len(uids)} answers to open questions "
                    f"(more than {MAX_MESSAGES}); refusing to pick among them"
                )
            out: List[Reply] = []
            for uid in sorted(uids):  # oldest first
                status, parts = client.uid("FETCH", str(uid), "(RFC822.SIZE)")
                head = b" ".join(p for p in parts if isinstance(p, bytes))
                size = re.search(rb"RFC822\.SIZE (\d+)", head)
                if status != "OK" or not size or int(size.group(1)) > MAX_MESSAGE_BYTES:
                    continue
                status, parts = client.uid("FETCH", str(uid), "(BODY.PEEK[])")
                raw = next((p[1] for p in parts if isinstance(p, tuple)), None)
                if status != "OK" or raw is None:
                    continue
                message = email.message_from_bytes(raw, policy=email.policy.default)
                judged = self._judge(message, sent)
                if judged is None:
                    continue
                out.append(
                    Reply(
                        event_id=judged[0],
                        reply_id=f"imap:{validity}:{uid}",
                        verified=judged[1],
                        text=plain_text(message),
                        thread=judged[2],
                        message_id=" ".join(
                            _MSGID.findall(str(message.get("Message-ID", "")))[:1]
                        ),
                    )
                )
            return out

        return self._imap_do(work)


__all__ = ["MailChannel", "compose", "plain_text"]

# EOF
