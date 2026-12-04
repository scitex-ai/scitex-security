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

stdout is the payload only; every diagnostic goes to stderr; failures exit
non-zero. No secret is ever passed on a command line, to gpg or otherwise.
"""

from ._common import MAX_SECRET_BYTES, SecretError, bash_quote
from ._decrypt import check_output_path, decrypt, resolve, shred_hint, staged_plaintext
from ._encrypt import EncryptResult, encrypt
from ._gpg import Recipient, recipients
from ._store import (
    StoreListing,
    candidate_stores,
    list_targets,
    rank_targets,
    recipient_repo,
    write_store,
)

__all__ = [
    "MAX_SECRET_BYTES",
    "EncryptResult",
    "Recipient",
    "SecretError",
    "StoreListing",
    "bash_quote",
    "candidate_stores",
    "check_output_path",
    "decrypt",
    "encrypt",
    "list_targets",
    "rank_targets",
    "recipient_repo",
    "recipients",
    "resolve",
    "shred_hint",
    "staged_plaintext",
    "write_store",
]

# EOF
