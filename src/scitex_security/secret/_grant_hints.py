#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_grant_hints.py

"""What to do next, for every refusal of a request (``GrantEngine.request``).

A refusal is never silent: the caller gets ``request refused: <why>`` and
these lines below it, saying what will work instead.
"""

from __future__ import annotations

from typing import List

HINTS = {
    "ttl": "  ask for {limit} or less (--ttl {limit}); the operator can raise "
    "the limit on the keeper: scitex-security keeper configure --set max_ttl=8h",
    "allow": "  the keeper lends only names on its allow list; the operator "
    "adds one on the keeper: scitex-security keeper allow {stem}",
    "missing": "  the operator stores it on the keeper: "
    "scitex-security keeper add {stem}   (names: secret list-capabilities)",
    "dup": "  use the grant you have: scitex-security secret exec {stem} -- CMD "
    "(or wait for it: secret grant-wait {grant}; drop it: secret revoke {grant})",
    "pending": "  the operator answers one question at a time: wait for the open "
    "one (secret grant-status --everyone on the keeper) and ask again after it",
    "pending_client": "  wait for your open request: secret grant-wait {grant}",
    "factor": "  the operator fixes this on the keeper; nothing the agent "
    "sends can approve until then",
    "rate": "  {limit} requests per hour per caller: reuse an approved grant "
    "(secret exec) or ask again after {retry}; the operator can raise it: "
    "scitex-security keeper configure --set max_requests_per_hour=N",
}


def hint(key: str, **fields: object) -> List[str]:
    return [HINTS[key].format(**fields)]


__all__ = ["HINTS", "hint"]

# EOF
