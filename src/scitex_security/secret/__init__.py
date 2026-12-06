#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/__init__.py

"""The GPG password store: encrypt to every recipient host, decrypt byte-exact.

This is the single source of truth for what the ``encrypt.sh`` /
``decrypt.sh`` shell tools used to do; those are now thin wrappers around
``scitex-security secret ...``.

Python API
    :func:`encrypt` -- store a secret (path, bytes, stream, or stdin) as
    ``NAME.gpg``, encrypted to every recipient, verified structurally and by
    round trip, previous ciphertext kept until then.
    :func:`decrypt` -- the exact stored bytes, or a fresh 0600 file.
    :func:`list_targets` -- the store's entries, filtered, noise hidden.
    :func:`recipients` -- the validated recipient list.

CLI
    ``scitex-security secret encrypt -t NAME.gpg [-f FILE] [--allow-loose-perms]``
    ``scitex-security secret decrypt -t TARGET [-y] [-a] [-o FILE | --force-tty]``
    ``scitex-security secret list [PATTERN] [-a]``
    ``scitex-security secret list-recipients``

Just-in-time grants (``_grant_*`` modules; skill ``10_secret-grants``)
    A *restricted* secret is encrypted only to a keeper's key. ``secret
    request`` asks the operator, ``secret read-granted`` releases it to the
    caller while an approved grant lasts, ``secret revoke`` ends it;
    :class:`GrantEngine` is the keeper, ``secret serve-grants`` serves it.

Agent-blind use (``_use_*`` modules; skill ``12_agent-blind-use``)
    A restricted secret stored with a use policy is used BY the keeper on
    the agent's behalf, never handed over: :mod:`use` (``use.http``,
    ``use.ssh``) and ``secret exec-http`` / ``secret login-ssh`` / ``secret
    serve-proxy``.

stdout is the payload only; every diagnostic goes to stderr; failures exit
non-zero. No secret is ever passed on a command line, to gpg or otherwise.
"""

from . import _use_client as use
from ._common import MAX_SECRET_BYTES, SecretError, bash_quote
from ._decrypt import check_output_path, decrypt, resolve, shred_hint, staged_plaintext
from ._encrypt import EncryptResult, encrypt
from ._gpg import Recipient, recipients
from ._grant_channel import ApprovalChannel, Ask, ChannelError, Reply
from ._grant_engine import GrantEngine
from ._grant_factor import ApprovalFactor, TotpStore, Verdict
from ._grant_model import Caller, Grant, GrantSettings, GrantState
from ._store import (
    StoreListing,
    candidate_stores,
    list_targets,
    rank_targets,
    recipient_repo,
    write_store,
)
from ._use_client import HttpResponse, NoGrantError
from ._use_policy import UsePolicy, parse_policy

__all__ = [
    "MAX_SECRET_BYTES",
    "ApprovalChannel",
    "ApprovalFactor",
    "Ask",
    "Caller",
    "ChannelError",
    "EncryptResult",
    "Grant",
    "GrantEngine",
    "GrantSettings",
    "GrantState",
    "HttpResponse",
    "NoGrantError",
    "UsePolicy",
    "Recipient",
    "Reply",
    "SecretError",
    "StoreListing",
    "TotpStore",
    "Verdict",
    "bash_quote",
    "candidate_stores",
    "check_output_path",
    "decrypt",
    "encrypt",
    "list_targets",
    "parse_policy",
    "rank_targets",
    "recipient_repo",
    "recipients",
    "resolve",
    "shred_hint",
    "staged_plaintext",
    "use",
    "write_store",
]

# EOF
