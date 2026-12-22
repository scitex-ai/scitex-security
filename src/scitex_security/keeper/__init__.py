#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/__init__.py

"""Operator commands for the secret keeper host (``scitex-security keeper``).

The keeper deployment (systemd unit, account, venv, config, store) is found
automatically (:func:`discover`); the CLI re-runs itself as the keeper
account when needed, so the operator never types sudo -u or a path.
"""

from ._discover import Deployment, discover, parse_unit

__all__ = ["Deployment", "discover", "parse_unit"]

# EOF
