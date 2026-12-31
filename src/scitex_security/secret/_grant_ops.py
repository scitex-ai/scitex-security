#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_ops.py

"""What a caller may ask the keeper to do, by role.

A **client** (any caller that is not an administrator: an agent on the
keeper host, or anyone coming through the relay) may:

``request``   ask for a grant
``status``    see its own grants
``read``      read a secret it holds an approved grant for
``revoke``    close its own grants
``http.forward``  send one HTTP request with the secret added by the keeper
``ssh.certify``   get a short-lived SSH certificate signed by the secret (a CA)

(the last two need an approved grant too, and never return the secret;
see ``_grant_use``)

An **administrator** (the operator, on the keeper host itself: the keeper's
own account, root, and accounts listed in ``secret_grants.admin_users``)
may also see and revoke everyone's grants and:

``put``       store or replace a restricted secret, with its use policy
``retire``    take one out of use
``history``   read a limited, verified projection of the audit log

Storing is an administrator's act because whoever chooses the ciphertext
chooses what an approved reader will receive. The keeper also checks that a
stored ciphertext is encrypted to the pinned keys of the restricted class
and to nothing else, so a recipient slipped into a key directory cannot
read later secrets.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import shutil
import tempfile
from pathlib import Path
from typing import List

from ._common import MAX_SECRET_BYTES, SecretError
from ._grant_engine import GrantEngine
from ._grant_model import Caller, secret_name
from ._grant_use import USE_OPS, use
from ._use_policy import (
    POLICY_SUFFIX,
    encode_policy,
    load_policy,
    parse_policy,
    policy_path,
)

CLIENT_OPS = (
    "request",
    "script.request",
    "capabilities",
    "status",
    "read",
    "revoke",
) + USE_OPS
ADMIN_OPS = ("put", "retire", "ssh.krl", "history")
RETIRED_SUBDIR = ".retired"
#: The last policy stored for each name; retire and cleanup leave it.
HISTORY_SUBDIR = ".policy-history"
OPERATOR_ONLY = "this operation is for the operator, on the keeper host itself"
HISTORY_FIELDS = (
    "ts",
    "event",
    "grant",
    "name",
    "agent",
    "by_agent",
    "by_host",
    "op",
    "method",
    "host",
    "status",
    "principals",
    "valid_s",
    "serial",
)


def _history(engine: GrantEngine, limit: object) -> dict:
    """Return recent audited events, omitting reason, request bodies and values."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise SecretError("history limit must be an integer from 1 to 100", code=2)
    with engine.state.locked():
        total = engine.state.verify_audit()
        records = engine.state.read_audit()[-limit:]
    return {
        "total": total,
        "events": [
            {key: record[key] for key in HISTORY_FIELDS if key in record}
            for record in reversed(records)
        ],
    }


def _capabilities(engine: GrantEngine, caller: Caller) -> list[dict[str, str]]:
    """Return published use-only entries for the authenticated relay client."""
    settings = engine.settings
    if not caller.client:
        return []
    entries = settings.discoverable.get(caller.client, {})
    capabilities = []
    with engine.state.locked():
        for name, description in sorted(entries.items()):
            if not settings.requestable(name) or not (settings.store / name).is_file():
                continue
            policy, _ = load_policy(settings.store, name)
            if not policy.releasable:
                capabilities.append({"name": name, "description": description})
    return capabilities


def _public(engine: GrantEngine, grants) -> list:
    now = engine.clock()
    return [g.public(now) for g in grants]


def _poll(engine: GrantEngine, out: dict) -> None:
    """Settle pending grants before answering; a channel that cannot be read
    is reported, and changes nothing."""
    try:
        engine.poll()
    except SecretError as exc:
        out.setdefault("warnings", []).append(exc.message)


def pinned_fingerprints(settings) -> List[str]:
    """Fingerprints a restricted secret must be encrypted to: the pinned
    list of the config, else the keys in the recipient directory."""
    if settings.recipient_fingerprints:
        return list(settings.recipient_fingerprints)
    from ._gpg import recipients

    return [r.fingerprint.upper() for r in recipients(directory=settings.recipients)]


def check_recipients(enc_file: Path, settings) -> None:
    """Refuse a ciphertext that is not encrypted to exactly the pinned keys."""
    from ._gpg import encrypted_to, encryption_keyids

    pinned = pinned_fingerprints(settings)
    if not pinned:
        raise SecretError(
            "no keys are pinned for restricted secrets "
            "(secret_grants.recipient_fingerprints)"
        )
    allowed = {fpr: set(encryption_keyids(fpr)) for fpr in pinned}
    unknown = [fpr for fpr, ids in allowed.items() if not ids]
    if unknown:
        raise SecretError(
            f"the keeper's keyring lacks pinned key(s): {' '.join(unknown)}"
        )
    found = encrypted_to(enc_file)
    reached = {fpr for fpr, ids in allowed.items() if any(k in ids for k in found)}
    extra = [k for k in found if not any(k in ids for ids in allowed.values())]
    if extra or reached != set(pinned) or len(found) != len(pinned):
        raise SecretError(
            "put: the ciphertext is not encrypted to exactly the pinned keys "
            f"({len(found)} recipient(s) found, {len(extra)} of them not pinned)"
        )


def _put(engine: GrantEngine, payload: dict, caller: Caller) -> dict:
    """Store a ciphertext, once the keeper has checked who can open it and
    proved that it can."""
    from ._gpg import decrypt_bytes

    name = secret_name(str(payload.get("name") or ""))
    policy = parse_policy(payload.get("policy"))
    try:
        blob = base64.b64decode(str(payload.get("ciphertext_b64") or ""), validate=True)
    except ValueError:
        raise SecretError("put: the ciphertext is not base64") from None
    if not blob or len(blob) > MAX_SECRET_BYTES:
        raise SecretError("put: the ciphertext is empty or too large")
    store = engine.settings.store
    store.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(store, 0o700)
    target = store / name
    with engine.state.locked():
        now = engine.clock()
        if target.exists() and not payload.get("replace"):
            raise SecretError(
                f"restricted secret '{name}' already exists",
                ["  replace it deliberately:  ... encrypt --restricted --replace"],
            )
        if payload.get("policy") is None:
            # Replacing the value (a rotation), or storing again a name that
            # was retired, keeps the last use policy: forgetting --policy must
            # not turn a use-only secret into a releasable one. To change or
            # drop it, pass a policy (e.g. {release: grant}).
            if target.exists():
                policy, _ = load_policy(store, name)
            else:
                policy = _retired_policy(store, name) or policy
        old_umask = os.umask(0o077)
        work = Path(tempfile.mkdtemp(prefix=".incoming.", dir=str(store)))
        try:
            (work / name).write_bytes(blob)
            check_recipients(work / name, engine.settings)
            try:
                plain = decrypt_bytes(work / name, MAX_SECRET_BYTES)
            except SecretError:
                raise SecretError(
                    f"put: the keeper cannot open this ciphertext for '{name}'",
                    [
                        "  encrypt it to the keeper's key:  "
                        "scitex-security secret encrypt --restricted -t NAME.gpg"
                    ],
                ) from None
            extra = _check_use(policy, plain)
            del plain
            sidecar = policy_path(store, name)
            if policy.http or policy.ssh_cert or policy.release != "grant":
                (work / "policy").write_bytes(encode_policy(policy))
                os.replace(work / "policy", sidecar)
            else:
                sidecar.unlink(missing_ok=True)
            history = _history_path(store, name)
            history.parent.mkdir(exist_ok=True, mode=0o700)
            (work / "history").write_bytes(encode_policy(policy))
            os.replace(work / "history", history)
            os.replace(work / name, target)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            os.umask(old_umask)
        digest = hashlib.sha256(blob).hexdigest()
        engine.state.audit(
            "stored",
            now,
            caller=caller,
            name=name,
            sha256=digest,
            replaced=bool(payload.get("replace")) or None,
            use=policy.describe() or None,
        )
    # A grant asked for the old content must not release the new one.
    closed = engine.revoke(name, caller)
    out = {"name": name, "sha256": digest, "revoked": [g.id for g in closed]}
    out.update(use=policy.describe(), release=policy.release, **extra)
    return out


def _check_use(policy, plain: bytes) -> dict:
    """Prove now that a declared use can work with this value, so a bad
    store is found by the administrator, not by an approved agent."""
    if policy.http is not None:
        from ._use_http import token_of

        token_of(plain)
        return {}
    if policy.ssh_cert is not None:
        from ._use_ssh import ca_public_key

        return {"ca_public_key": ca_public_key(plain)}
    return {}


def _history_path(store: Path, name: str) -> Path:
    return store / HISTORY_SUBDIR / (name + POLICY_SUFFIX)


def _retired_policy(store: Path, name: str):
    """The last policy stored under ``name`` (kept apart from .retired/, so
    cleaning that up cannot make a use-only name releasable), or None."""
    path = _history_path(store, name)
    if not path.is_file():
        return None
    import json

    try:
        return parse_policy(json.loads(path.read_bytes()))
    except (ValueError, SecretError):
        raise SecretError(
            f"the last use policy of '{name}' cannot be read; "
            "store it again with an explicit --policy"
        ) from None


def _ssh_krl(engine: GrantEngine, payload: dict, caller: Caller) -> dict:
    """A revocation list of the certificates issued under revoked grants of
    an SSH CA secret (operator, on the keeper)."""
    from ._gpg import decrypt_bytes
    from ._grant_model import REVOKED
    from ._use_ssh import revocation_list

    name = secret_name(str(payload.get("name") or ""))
    policy, _ = load_policy(engine.settings.store, name)
    if policy.ssh_cert is None:
        raise SecretError(f"'{name[:-4]}' is not an SSH certificate authority")
    with engine.state.locked():
        now = engine.clock()
        grants = engine.state.load_all()
        engine._sweep(grants, now)
        serials = sorted(
            {
                n
                for g in grants
                if g.name == name and g.state == REVOKED
                for n in g.serials
            }
        )
        key = decrypt_bytes(engine._ciphertext(name), MAX_SECRET_BYTES)
        engine.state.audit(
            "ssh-krl", now, caller=caller, name=name, serials=len(serials)
        )
    krl = revocation_list(key, serials)
    return {"name": name, "serials": serials, "krl_b64": base64.b64encode(krl).decode()}


def _retire(engine: GrantEngine, payload: dict, caller: Caller) -> dict:
    """Close every grant for a secret and move its ciphertext aside."""
    name = secret_name(str(payload.get("name") or ""))
    target = engine.settings.store / name
    if not target.is_file():
        raise SecretError(f"no restricted secret named '{name}'")
    revoked = engine.revoke(name, caller)
    with engine.state.locked():
        now = engine.clock()
        aside = engine.settings.store / RETIRED_SUBDIR
        aside.mkdir(exist_ok=True, mode=0o700)
        stamp = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ"
        )
        os.replace(target, aside / f"{name}.{stamp}")
        sidecar = policy_path(engine.settings.store, name)
        if sidecar.exists():
            os.replace(sidecar, aside / f"{sidecar.name}.{stamp}")
        engine.state.audit("retired", now, caller=caller, name=name)
    return {"name": name, "revoked": [g.id for g in revoked]}


def dispatch(
    engine: GrantEngine, op: str, payload: dict, caller: Caller, admin: bool = False
) -> dict:
    """Run one operation for ``caller`` and return its (JSON-able) result.

    ``admin`` is decided by whoever calls this (the socket server, from the
    caller's Unix user; the command line, when the process is its own
    keeper), never by the request.
    """
    out: dict = {}
    if op in ADMIN_OPS and not admin:
        engine.audit_refusal(op, caller, OPERATOR_ONLY)
        raise SecretError(f"{op}: {OPERATOR_ONLY}")
    if op in ("request", "script.request"):
        if (op == "script.request") != (payload.get("script_sha") is not None):
            raise SecretError("script requests require their own operation and digest")
        grant = engine.request(
            str(payload.get("name") or ""),
            str(payload.get("reason") or ""),
            payload.get("ttl"),
            caller,
            script_sha=payload.get("script_sha"),
        )
        out["grant"] = grant.public(engine.clock())
    elif op == "capabilities":
        out["capabilities"] = _capabilities(engine, caller)
    elif op == "status":
        _poll(engine, out)
        everyone = bool(payload.get("everyone")) and admin
        out["grants"] = _public(
            engine,
            engine.status(
                None if everyone else caller,
                include_closed=bool(payload.get("all")),
            ),
        )
    elif op == "read":
        _poll(engine, out)
        data = engine.read(str(payload.get("name") or ""), caller)
        out["secret_b64"] = base64.b64encode(data).decode("ascii")
    elif op == "revoke":
        out["grants"] = _public(
            engine,
            engine.revoke(
                payload.get("target"),
                caller,
                everything=bool(payload.get("all")),
                dry_run=bool(payload.get("dry_run")),
                own_only=not admin,
            ),
        )
    elif op in USE_OPS:
        _poll(engine, out)
        out.update(use(engine, op, payload, caller))
    elif op == "put":
        out.update(_put(engine, payload, caller))
    elif op == "retire":
        out.update(_retire(engine, payload, caller))
    elif op == "ssh.krl":
        out.update(_ssh_krl(engine, payload, caller))
    elif op == "history":
        out.update(_history(engine, payload.get("limit", 50)))
    else:
        raise SecretError(f"unknown operation '{op}'", code=2)
    return out


__all__ = [
    "ADMIN_OPS",
    "CLIENT_OPS",
    "check_recipients",
    "dispatch",
    "pinned_fingerprints",
]

# EOF
