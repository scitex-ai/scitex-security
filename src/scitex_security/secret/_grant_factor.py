#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_factor.py

"""Approval factors: what an answer must prove before a grant is approved.

The approval channel (``_grant_channel``) carries the operator's answer; a
*factor* decides whether that answer proves anything. A grant is approved
only when EVERY configured factor accepts the same answer.

``code``
    Ties the answer to one grant. Satisfied by the one-time code sent with
    the question, typed back; or, on a channel that binds replies by thread
    (``binds_replies``: the mail channel), by a verified reply whose
    ``In-Reply-To`` / ``References`` name the Message-ID of THIS grant's
    question (``Grant.question_ref``). Either way anyone who can read the
    question has it: it binds, it does not authenticate. A code that is
    typed must match, even in a threaded reply. On the operator console
    (``_grant_review``) the grant is the one the operator chose on the page,
    passed by the review account as ``bound_grant``; no channel reply can
    carry that proof (``settle_reply``).

``totp``
    A 6-digit code from the operator's authenticator app (RFC 6238,
    HMAC-SHA1, 30 s steps). Its secret is created on the keeper, shown once
    as a QR code, and stored only in the keeper's state directory, so
    reading or forging the operator's mail is not enough to approve.

    * A step is accepted once, and only if it is newer than every step
      accepted before: a code seen in one answer cannot be replayed in
      another, even for a different grant.
    * The window is ``totp_max_age`` back (default 5 minutes: the answer
      travels by mail and is read at the next poll) and one step ahead
      (clock drift). ``totp_max_age: 30s`` gives the strict RFC window.
      A code typed on the console page arrives at once and gets
      ``review_totp_max_age`` (default 60 s) instead.
    * Five wrong codes in ten minutes lock the factor for the rest of
      those ten minutes; ten in a day lock it until the operator unlocks it
      on the keeper (``secret enroll-totp --unlock``), and he is told.

Configured as ``secret_grants.factors`` (default ``[code, totp]``). Any
other factor is named ``package.module:factory``; the factory is called
with the settings and returns an object with :class:`ApprovalFactor`'s
attributes. A passkey factor would plug in the same way.

Call :class:`TotpStore` with the grant state lock held.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import json
import os
import re
import secrets as _secrets
import struct
import tempfile
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import List, Mapping, Optional, Protocol, Sequence, runtime_checkable

from ._common import SecretError

DIGITS = 6
PERIOD_S = 30
AHEAD_STEPS = 1
MAX_FAILURES = 5
FAILURE_WINDOW_S = 600
#: Wrong codes in 24 hours before the factor stays locked until the operator
#: unlocks it on the keeper. Without it, guessing could go on for months.
MAX_FAILURES_PER_DAY = 10
DAY_S = 86400
LOCKED = (
    "the authenticator is locked after too many wrong codes; the operator "
    "unlocks it on the keeper (secret enroll-totp --unlock)"
)
DEFAULT_FACTORS = ("code", "totp")


@dataclass(frozen=True)
class Verdict:
    """One factor's view of one answer.

    ``counts`` says whether a refusal is the answerer's mistake (it then
    counts towards closing the grant) or the keeper's state (a locked or
    missing factor does not).
    """

    ok: bool
    reason: str = ""
    counts: bool = True
    #: Set when this answer made the factor lock itself: the operator is told.
    alert: str = ""


@runtime_checkable
class ApprovalFactor(Protocol):
    name: str

    def unready(self) -> str:
        """Why this factor cannot be used right now ("" when it can)."""
        ...

    def verify(self, grant, proof: Mapping[str, str], now: float) -> Verdict: ...


_KEYWORD = r"(?:OK(?![A-Z])|はい)"
_CODE = r"([A-Z0-9]{4})[\s-]?([A-Z0-9]{4})(?![A-Z0-9])"
_TOTP = r"(\d{3})[\s-]?(\d{3})(?!\d)"
_APPROVE_RE = re.compile(
    rf"^(?:\d{{1,2}}\s+)?{_KEYWORD}[\s:,、]*(?:{_CODE}[\s,:/、-]*)?(?:{_TOTP})?",
    re.IGNORECASE,
)
#: The authenticator's six digits and nothing else on the line.
_BARE_RE = re.compile(rf"^{_TOTP}$")
_DENY_RE = re.compile(r"^(?:NO|DENY)(?![A-Z])|^いいえ|^拒否|^1\s+B\b", re.IGNORECASE)


def parse_decision(text: str) -> "tuple[str, str, str]":
    """``("approve", code, totp)``, ``("deny", "", "")`` or ``("", "", "")``.

    Only the first non-empty line counts, so nothing quoted below it (the
    original question, with its code) can approve by itself. Approving
    lines: ``123456`` (the authenticator code alone), ``OK 123456``,
    ``ok123456``, ``はい 123456``, and the older ``OK <code> 123456``.
    Refusing: ``NO``, ``いいえ``, ``拒否``. ``totp`` is the 6-digit group
    (``123456`` or ``123 456``); ``code`` the 8-character request code
    when one was typed.
    """
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    # As typed on a Japanese keyboard: full-width letters and digits, quotation
    # brackets around the line, and the dashes a phone offers in place of "-".
    first = unicodedata.normalize("NFKC", first).strip("\"'` 「」『』")
    first = re.sub("[ー‐‑‒–—―−]", "-", first)
    if _DENY_RE.match(first):
        return "deny", "", ""
    m = _BARE_RE.match(first)
    if m:
        return "approve", "", m.group(1) + m.group(2)
    m = _APPROVE_RE.match(first)
    if m:
        return (
            "approve",
            (m.group(1) or "") + (m.group(2) or ""),
            (m.group(3) or "") + (m.group(4) or ""),
        )
    return "", "", ""


# ---------------------------------------------------------------------- code
class CodeFactor:
    """The one-time code that was sent with the question."""

    name = "code"

    def unready(self) -> str:
        return ""

    def verify(self, grant, proof: Mapping[str, str], now: float) -> Verdict:
        typed = proof.get("code", "")
        bound = str(proof.get("bound_grant", "") or "")
        if bound and not typed:
            # Set only by the console path: the grant the operator picked.
            if hmac.compare_digest(bound.encode(), str(grant.id).encode()):
                return Verdict(True)
            return Verdict(False, "an approval for another request")
        if typed:
            # A code that was typed must be this grant's, threaded or not.
            return (
                Verdict(True)
                if grant.code_matches(typed)
                else Verdict(False, "wrong code")
            )
        thread = str(proof.get("thread", "") or "")
        ref = str(getattr(grant, "question_ref", "") or "")
        # The question, or one of the keeper's "could not approve" mails
        # about this grant (``Grant.thread_refs``, made by the keeper too).
        refs = [ref, *getattr(grant, "thread_refs", ())] if ref else []
        if thread and refs:
            hits = [hmac.compare_digest(thread.encode(), str(r).encode()) for r in refs]
            if any(hits):
                return Verdict(True)
            return Verdict(False, "a reply to another request's question")
        return Verdict(False, "wrong code")


# ---------------------------------------------------------------------- totp
def hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str:
    """RFC 4226 HOTP value for ``counter`` (HMAC-SHA1, dynamic truncation)."""
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**digits)).zfill(digits)


def totp(secret: bytes, at: float, digits: int = DIGITS, period: int = PERIOD_S) -> str:
    """RFC 6238 TOTP value at Unix time ``at``."""
    return hotp(secret, int(at // period), digits)


class TotpStore:
    """The authenticator secret and its replay state, in the keeper's
    state directory (``totp.json``, 0600)."""

    def __init__(self, directory: Path, max_age_s: int = 300):
        self.path = Path(directory) / "totp.json"
        self.max_age_s = max(PERIOD_S, int(max_age_s))

    # storage --------------------------------------------------------------
    def _load(self) -> Optional[dict]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError:
            raise SecretError(f"unreadable authenticator state {self.path}") from None

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.path.parent, 0o700)  # also when it already existed
        fd, tmp = tempfile.mkstemp(prefix=".totp.", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    @staticmethod
    def _key(data: dict) -> bytes:
        return base64.b32decode(data["secret"])

    # enrolment ------------------------------------------------------------
    def state(self) -> str:
        """``"absent"``, ``"unconfirmed"``, ``"locked"`` or ``"enrolled"``."""
        data = self._load()
        if data is None:
            return "absent"
        if data.get("locked"):
            return "locked"
        return "enrolled" if data.get("confirmed") else "unconfirmed"

    def enroll(
        self,
        *,
        issuer: str = "scitex-security",
        account: str = "keeper",
        replace: bool = False,
        secret: Optional[bytes] = None,
    ) -> str:
        """Create a new secret and return its ``otpauth://`` URI.

        The URI IS the secret: show it to the operator once (as a QR code)
        and nowhere else. The factor stays unusable until :meth:`confirm`
        has seen one code from the app. ``secret`` is for known test
        vectors; leave it unset otherwise.
        """
        if self._load() is not None and not replace:
            raise SecretError(
                "an authenticator is already enrolled",
                ["  to replace it deliberately:  ... enroll-totp --replace"],
            )
        key = secret if secret is not None else _secrets.token_bytes(20)
        b32 = base64.b32encode(key).decode("ascii")
        self._save({"secret": b32, "confirmed": False, "last_step": 0, "failures": []})
        label = urllib.parse.quote(f"{issuer}:{account}")
        query = urllib.parse.urlencode(
            {
                "secret": b32.rstrip("="),
                "issuer": issuer,
                "algorithm": "SHA1",
                "digits": DIGITS,
                "period": PERIOD_S,
            }
        )
        return f"otpauth://totp/{label}?{query}"

    def confirm(self, code: str, now: float) -> None:
        """Activate the enrolment with one code from the app."""
        data = self._load()
        if data is None:
            raise SecretError("no authenticator to confirm: run enroll-totp first")
        if data.get("confirmed"):
            raise SecretError("the authenticator is already confirmed")
        verdict = self._check(data, code, now)
        self._save(data)
        if not verdict.ok:
            raise SecretError(f"not confirmed: {verdict.reason}")
        data["confirmed"] = True
        self._save(data)

    # verification ---------------------------------------------------------
    def _check(
        self, data: dict, code: str, now: float, max_age_s: Optional[int] = None
    ) -> Verdict:
        fails: List[float] = [t for t in data.get("failures", []) if t > now - DAY_S]
        data["failures"] = fails
        if data.get("locked"):
            return Verdict(False, LOCKED, counts=False)
        if sum(t > now - FAILURE_WINDOW_S for t in fails) >= MAX_FAILURES:
            return Verdict(
                False,
                "authenticator locked after too many wrong codes; try again later",
                counts=False,
            )
        code = "".join(ch for ch in str(code) if ch.isdigit())
        key = self._key(data)
        newest = int(now // PERIOD_S) + AHEAD_STEPS
        age = self.max_age_s if max_age_s is None else max(PERIOD_S, int(max_age_s))
        oldest = max(0, int((now - age) // PERIOD_S))
        last = int(data.get("last_step", 0))
        hit = None
        if len(code) == DIGITS:
            for step in range(newest, oldest - 1, -1):
                # Compare every step (no early exit on the first match).
                if hmac.compare_digest(hotp(key, step), code) and hit is None:
                    hit = step
        if hit is not None and hit > last:
            data["last_step"] = hit
            return Verdict(True)
        fails.append(now)
        alert = ""
        if len(fails) >= MAX_FAILURES_PER_DAY:
            data["locked"] = True
            alert = f"{len(fails)} wrong authenticator codes in 24 hours: " + LOCKED
        if hit is not None:
            return Verdict(False, "authenticator code was already used", alert=alert)
        return Verdict(False, "wrong or expired authenticator code", alert=alert)

    def unlock(self) -> None:
        """Lift a lock set by the daily cap (the operator, on the keeper)."""
        data = self._load()
        if data is None:
            raise SecretError("no authenticator is enrolled")
        data["locked"] = False
        data["failures"] = []
        self._save(data)

    def verify(
        self, code: str, now: float, max_age_s: Optional[int] = None
    ) -> Verdict:
        """Check one code; ``max_age_s`` sets this answer's window (at
        least one step) instead of the store's."""
        data = self._load()
        if data is None or not data.get("confirmed"):
            return Verdict(False, "no authenticator is enrolled", counts=False)
        verdict = self._check(data, code, now, max_age_s)
        self._save(data)
        return verdict


class TotpFactor:
    """A code from the operator's authenticator app."""

    name = "totp"

    def __init__(self, store: TotpStore):
        self.store = store

    def unready(self) -> str:
        state = self.store.state()
        if state == "enrolled":
            return ""
        if state == "locked":
            return LOCKED
        if state == "unconfirmed":
            return (
                "the authenticator enrolment is not confirmed "
                "(on the keeper: secret enroll-totp --confirm CODE)"
            )
        return "no authenticator is enrolled (on the keeper: secret enroll-totp)"

    def verify(self, grant, proof: Mapping[str, str], now: float) -> Verdict:
        max_age = proof.get("totp_max_age_s")
        return self.store.verify(
            proof.get("totp", ""), now, int(max_age) if max_age else None
        )


# ------------------------------------------------------------------- loading
def load_factors(settings) -> List[ApprovalFactor]:
    """The factors named in ``settings.factors``, in order."""
    names: Sequence[str] = settings.factors
    if not names:
        raise SecretError("secret_grants.factors is empty: at least 'code' is needed")
    out: List[ApprovalFactor] = []
    for name in names:
        if name == "code":
            out.append(CodeFactor())
        elif name == "totp":
            out.append(TotpFactor(TotpStore(settings.dir, settings.totp_max_age_s)))
        else:
            module, _, attr = str(name).partition(":")
            try:
                if not module or not attr:
                    raise ImportError("use 'code', 'totp' or 'package.module:factory'")
                factor = getattr(importlib.import_module(module), attr)(settings)
            except (ImportError, AttributeError) as exc:
                raise SecretError(
                    f"cannot load approval factor '{name}': {exc}"
                ) from None
            if not isinstance(factor, ApprovalFactor):
                raise SecretError(
                    f"approval factor '{name}' has no name / unready() / verify()"
                )
            out.append(factor)
    if "code" not in [f.name for f in out]:
        # Without it an answer is not tied to one grant.
        raise SecretError("secret_grants.factors must include 'code'")
    return out


__all__ = [
    "ApprovalFactor",
    "CodeFactor",
    "TotpFactor",
    "TotpStore",
    "Verdict",
    "hotp",
    "load_factors",
    "parse_decision",
    "totp",
]

# EOF
