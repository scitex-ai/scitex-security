#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/__init__.py

"""Credential audit and rotation for a signed, encrypted credential store.

Audit
    :func:`local_status` / ``credentials status``: store vs installed
    manifest vs committed copy, by hash only.
    :func:`check_imap` / :func:`check_smtp` / ``credentials check``: does a
    stored credential still log in? ``OK`` / ``AUTH-FAIL``; nothing sent.

Rotation
    :func:`add_ciphertext` / ``credentials add``: add a NEW already-encrypted
    payload (one new entry + generation bump; ``install`` typed on the
    terminal always, no ``--yes``; controller only).
    :func:`approve_ciphertext` / ``credentials approve``: approve a value
    that is already encrypted (hash replacement + generation bump, signed
    by the pinned issuer, installed on every host).
    :func:`install_bundle` / ``credentials install-bundle``: send a kept,
    already signed bundle to the hosts that miss it after a failure.
    :func:`put_value` / :func:`put_values` / ``credentials put``: new
    values, typed hidden and tested at the mail server, one ``install`` for the list.
    ``credentials rotate``: type a new value for a shell payload (the
    ``rotate-credential`` flow).

Layout
    :func:`security_home` (``$SCITEX_SECURITY_HOME``) and
    :func:`migration_plan` / ``credentials migrate-layout --dry-run``.

Fleet facts come from the ``rotate_credential`` section of the
scitex-security config; nothing about a particular fleet is built in.
"""

from ._add import add_ciphertext, manifest_add_entry, manifest_delta_is_new
from ._approve import (
    approve_ciphertext,
    check_ciphertext,
    decrypts_cleanly,
    manifest_delta_is_replace,
    manifest_replace_hash,
)
from ._check import AUTH_FAIL, OK, CheckResult, check_imap, check_smtp
from ._layout import (
    ENV_HOME,
    MigrationStep,
    migration_plan,
    runtime_dir,
    security_home,
    store_dir,
    trust_link,
    trust_link_state,
)
from ._mutate import manifest_without, put_value, read_value_stdin, remove_payloads
from ._put_many import ask_values, hosts_behind, put_values
from ._release import install_bundle, log_decision
from ._status import StatusRow, local_status, parse_probe, remote_probe, rows_from

__all__ = [
    "AUTH_FAIL",
    "CheckResult",
    "ENV_HOME",
    "MigrationStep",
    "OK",
    "StatusRow",
    "add_ciphertext",
    "approve_ciphertext",
    "ask_values",
    "check_ciphertext",
    "check_imap",
    "check_smtp",
    "decrypts_cleanly",
    "hosts_behind",
    "install_bundle",
    "local_status",
    "log_decision",
    "manifest_add_entry",
    "manifest_delta_is_new",
    "manifest_delta_is_replace",
    "manifest_replace_hash",
    "manifest_without",
    "put_value",
    "put_values",
    "read_value_stdin",
    "remove_payloads",
    "migration_plan",
    "parse_probe",
    "remote_probe",
    "rows_from",
    "runtime_dir",
    "security_home",
    "store_dir",
    "trust_link",
    "trust_link_state",
]

# EOF
