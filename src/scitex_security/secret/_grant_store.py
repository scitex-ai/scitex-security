#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_store.py

"""``secret encrypt --restricted``: encrypt to the keeper's key only and hand
the ciphertext to the keeper (``put``). The plaintext never leaves this
process; only the ciphertext travels."""

from __future__ import annotations

import base64
import tempfile
from pathlib import Path
from typing import Optional

import scitex_logging as _slogging

from ._common import SecretError, say
from ._grant_model import GrantSettings

_STDOUT = _slogging.getPlainConsole(__name__)


def store_restricted(
    target: str,
    source_file: Optional[str],
    *,
    allow_loose_perms: bool = False,
    replace: bool = False,
    agent: Optional[str] = None,
    policy_file: Optional[str] = None,
) -> str:
    """Encrypt to the keeper's key only and hand the ciphertext to the keeper.

    The plaintext is encrypted here, in a private temp dir, to the keys in
    the restricted recipient directory; only the ciphertext travels.
    ``policy_file`` (YAML or JSON) declares the secret's use policy
    (``_use_policy``); the keeper checks it again and keeps it.
    """
    from ._encrypt import encrypt
    from ._use_policy import parse_policy

    policy = None
    if policy_file:
        import yaml

        try:
            policy = yaml.safe_load(Path(policy_file).read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise SecretError(f"--policy: not YAML/JSON ({type(exc).__name__})")
        parse_policy(policy)  # fail here, before anything is encrypted

    settings = GrantSettings.load()
    if settings.recipient_fingerprints:
        from ._gpg import recipients

        found = {
            r.fingerprint.upper() for r in recipients(directory=settings.recipients)
        }
        if found != set(settings.recipient_fingerprints):
            raise SecretError(
                f"the keys in {settings.recipients} are not the pinned ones "
                "(secret_grants.recipient_fingerprints); refusing to encrypt"
            )
    from ._grant_cli import keeper

    op = keeper(agent)
    with tempfile.TemporaryDirectory(prefix="scitex-restricted.") as tmp:
        result = encrypt(
            target,
            source_file,
            allow_loose_perms=allow_loose_perms,
            store=Path(tmp),
            recipient_dir=settings.recipients,
        )
        blob = result.path.read_bytes()
    stored = op(
        "put",
        name=target,
        ciphertext_b64=base64.b64encode(blob).decode("ascii"),
        replace=replace,
        policy=policy,
    )
    if stored.get("ca_public_key"):
        say("CA public key (put it in each target's TrustedUserCAKeys):")
        _STDOUT.emit(stored["ca_public_key"])
    if stored.get("use"):
        how = (
            "never released, only used through the keeper"
            if stored.get("release") == "never"
            else "used through the keeper, or released through a grant"
        )
        return f"stored restricted secret {stored['name']} ({how}): {stored['use']}"
    return (
        f"stored restricted secret {stored['name']} "
        f"({result.n_recipients} keeper key(s), opened by the keeper; "
        "released only through an approved grant)"
    )


__all__ = ["store_restricted"]

# EOF
