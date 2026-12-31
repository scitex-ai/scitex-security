#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_use.py

"""Agent-blind use of a restricted secret: the keeper does the sensitive step.

One rule for every kind of use: it needs a live, approved grant of the
caller (same transport identity and agent label, as for ``read``), for a
secret whose ciphertext AND use policy are unchanged since the request;
every use, and every refusal, is audited without headers, bodies or the
secret.

Backends (one per kind of use; the design's ``CredentialBackend``)::

    class Backend(Protocol):
        kind: str                                   # policy key: http, ssh_cert
        op: str                                     # protocol operation
        def check(self, policy, request, engine) -> object: ...
        def use(self, policy, checked, secret, grant, caller, engine, now) -> dict: ...

``check`` runs before the secret is decrypted and refuses anything the
policy does not allow; ``use`` returns the answer for the client and puts
what may be audited under ``"audit"`` (removed before the answer leaves).
The set is fixed in this module: a backend handles the decrypted secret,
so it is not a plug-in point.

A keeper serving a socket runs uses on worker threads and limits them
(:class:`UseLimiter`): one use in flight per caller and secret, and at most
``max_concurrent_uses`` in all, so a slow upstream delays only its own
caller while status, revoke and administration stay answered.
"""

from __future__ import annotations

import contextlib
import threading
import time
from typing import Iterator, Mapping, Optional, Protocol

from ._common import MAX_SECRET_BYTES, SecretError
from ._grant_model import APPROVED, REVOKED, Caller, Grant, secret_name
from ._use_policy import UsePolicy, load_policy

#: The error code a client turns into "ask for a grant first".
NO_GRANT = 3


class Backend(Protocol):
    kind: str
    op: str

    def check(self, policy: UsePolicy, request: Mapping, engine) -> object: ...

    def use(self, policy, checked, secret, grant, caller, engine, now) -> dict: ...


# -------------------------------------------------------------------- http
class HttpBackend:
    kind, op = "http", "http.forward"

    @staticmethod
    def limits(settings):
        from ._use_http import Limits

        return Limits(
            max_request_bytes=settings.http_max_request_bytes,
            max_response_bytes=settings.http_max_response_bytes,
            timeout_s=settings.http_timeout_s,
            private_ok=settings.upstream_private_ok,
            ca_file=str(settings.upstream_ca_file)
            if settings.upstream_ca_file
            else None,
        )

    def check(self, policy, request, engine):
        from ._use_http_check import check_request

        return check_request(
            policy.http, request, engine.settings.http_max_request_bytes
        )

    def use(self, policy, checked, secret, grant, caller, engine, now):
        from ._use_http import forward, token_of

        started = time.monotonic()
        answer = forward(
            policy.http,
            checked,
            token_of(secret),
            self.limits(engine.settings),
            getattr(engine, "resolve", None),
        )
        answer["audit"] = {
            "method": checked.method,
            "host": policy.http.host,
            "path": policy.http.base + checked.path,  # never the query
            "query_names": ",".join(checked.query_names) or None,
            "status": answer["status"],
            "bytes_out": answer["bytes_out"],
            "bytes_in": answer["bytes_in"],
            "response_mode": answer["response_mode"],
            "ms": int((time.monotonic() - started) * 1000),
        }
        return answer


# --------------------------------------------------------------------- ssh
class SshCertBackend:
    kind, op = "ssh_cert", "ssh.certify"

    def check(self, policy, request, engine):
        from ._use_ssh import check_public_key

        return check_public_key(request.get("public_key"))

    def use(self, policy, checked, secret, grant, caller, engine, now):
        from ._grant_model import iso
        from ._use_ssh import certify

        seconds = int(min(policy.ssh_cert.validity_s, grant.expires_at - now))
        who = f"{caller.agent}@{caller.client or caller.host}"
        cert, serial = certify(
            secret,
            policy.ssh_cert,
            checked,
            key_id=f"{grant.id} {who}",
            seconds=seconds,
        )
        return {
            "certificate": cert,
            "principals": list(policy.ssh_cert.principals),
            "valid_before": iso(now + seconds),
            "serial": serial,
            "audit": {
                "principals": ",".join(policy.ssh_cert.principals),
                "valid_s": seconds,
                "serial": serial,
                "key_type": checked.split()[0],
            },
        }


BACKENDS = {b.op: b for b in (HttpBackend(), SshCertBackend())}
BACKENDS["http.bound"] = BACKENDS["http.forward"]
USE_OPS = tuple(BACKENDS)


# ----------------------------------------------------------------- limits
class UseLimiter:
    """One use in flight per (caller, secret), at most ``total`` in all.
    A use that cannot start is refused at once, never queued."""

    def __init__(self, total: int = 4):
        self.total = max(1, int(total))
        self._lock = threading.Lock()
        self._busy: set = set()

    @contextlib.contextmanager
    def slot(self, key) -> Iterator[None]:
        with self._lock:
            if key in self._busy:
                raise SecretError(
                    "another use of this grant is still in flight; wait for it"
                )
            if len(self._busy) >= self.total:
                raise SecretError(
                    f"the keeper is busy ({self.total} uses in flight); try again"
                )
            self._busy.add(key)
        try:
            yield
        finally:
            with self._lock:
                self._busy.discard(key)


# ---------------------------------------------------------------- the rule
def _refuse(engine, now, caller, name, why, grant=None, code=1, notes=()):
    engine.state.audit(
        "use-refused", now, grant=grant, caller=caller, name=name, reason=why
    )
    return SecretError(why, list(notes), code)


def _approved_grant(
    engine, name: str, caller: Caller, now: float, grant_id=None
) -> Grant:
    grants = engine.state.load_all()
    engine._sweep(grants, now)
    from ._grant_binding import visible

    mine = [
        g
        for g in grants
        if g.name == name and g.belongs_to(caller) and visible(g, caller)
    ]
    if grant_id is not None:
        mine = [g for g in mine if g.id == grant_id]
    grant = next((g for g in mine if g.state == APPROVED), None)
    if grant is None:
        last = mine[-1] if mine else None
        why = (
            f"grant {last.id} is {last.state}"
            + (f" ({last.close_reason})" if last.close_reason else "")
            if last
            else "no grant for this owner and assignment"
        )
        stem = name[:-4]
        raise _refuse(
            engine,
            now,
            caller,
            name,
            f"no approved grant for '{stem}': {why}",
            code=NO_GRANT,
            notes=[
                f"  ask for one:  scitex-security secret request {stem} "
                "--reason '...' --ttl 30m"
            ],
        )
    return grant


def use(engine, op: str, request: Mapping, caller: Caller) -> dict:
    """Run one agent-blind use for ``caller``; see the module docstring."""
    name = secret_name(str(request.get("name") or ""))
    limiter: Optional[UseLimiter] = getattr(engine, "use_limiter", None)
    if limiter is None:
        return _use(engine, op, request, caller, name)
    with limiter.slot((caller.uid, caller.client, caller.agent, name)):
        return _use(engine, op, request, caller, name)


def _use(engine, op: str, request: Mapping, caller: Caller, name: str) -> dict:
    from ._gpg import decrypt_bytes
    from ._grant_binding import authorize

    backend = None if op == "script.claim" else BACKENDS[op]
    with engine.state.locked():
        now = engine.clock()
        selected = (
            request.get("grant_id") if op in ("script.claim", "http.bound") else None
        )
        grant = _approved_grant(engine, name, caller, now, selected)
        path = engine._ciphertext(name)
        try:
            policy, policy_digest = load_policy(engine.settings.store, name)
        except SecretError as exc:
            raise _refuse(engine, now, caller, name, exc.message, grant)
        if not path.is_file():
            raise _refuse(
                engine, now, caller, name, "the secret is no longer stored", grant
            )
        if (
            grant.ciphertext_sha256 and grant.ciphertext_sha256 != engine._digest(name)
        ) or (grant.policy_sha256 != policy_digest):
            engine._close(
                grant, REVOKED, "the stored secret or its policy changed", now
            )
            raise SecretError(
                f"grant {grant.id} is void: '{name[:-4]}' or its use policy changed "
                "after it was requested; ask again"
            )
        if backend is not None and getattr(policy, backend.kind) is None:
            raise _refuse(
                engine,
                now,
                caller,
                name,
                f"'{name[:-4]}' is not set up for {backend.kind} use",
                grant,
            )
        try:
            fixed = authorize(grant, op, request, now)
            checked = backend.check(policy, fixed, engine) if backend else None
        except SecretError as exc:
            raise _refuse(engine, now, caller, name, exc.message, grant, code=2)
        try:
            secret = decrypt_bytes(path, MAX_SECRET_BYTES)
        except SecretError:
            raise _refuse(
                engine,
                now,
                caller,
                name,
                "the keeper could not decrypt the secret",
                grant,
            ) from None
        grant.uses += 1
        if grant.binding:
            now = engine.clock()
            if not now < grant.expires_at:
                raise _refuse(engine, now, caller, name, "approval expired", grant)
            engine._close(grant, REVOKED, "single operation consumed", now)
        else:
            engine.state.save(grant)
    # The network or signing step runs without the state lock.
    try:
        if backend is None:
            import base64

            answer = {
                "relay_only": base64.b64encode(secret).decode("ascii"),
                "expires": grant.expires_at,
                "script_sha": grant.binding["sha256"],
            }
        else:
            answer = backend.use(policy, checked, secret, grant, caller, engine, now)
    except Exception as exc:  # every failure leaves a record, whatever it is
        why = exc.message if isinstance(exc, SecretError) else type(exc).__name__
        with engine.state.locked():
            engine.state.audit(
                "use-failed",
                engine.clock(),
                grant=grant,
                caller=caller,
                op=op,
                reason=why,
            )
        raise
    finally:
        del secret
    detail = answer.pop("audit", {})
    with engine.state.locked():
        if "serial" in detail:  # remembered for the revocation list
            fresh = next((g for g in engine.state.load_all() if g.id == grant.id), None)
            if fresh is not None:
                fresh.serials = list(fresh.serials) + [detail["serial"]]
                engine.state.save(fresh)
        engine.state.audit(
            "used",
            engine.clock(),
            grant=grant,
            caller=caller,
            op=op,
            uses=grant.uses,
            **detail,
        )
    return answer


__all__ = ["BACKENDS", "NO_GRANT", "USE_OPS", "UseLimiter", "use"]

# EOF
