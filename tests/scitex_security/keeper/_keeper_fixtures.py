"""Fixture text and stand-ins for a keeper host (no real systemctl or sudo)."""

from __future__ import annotations

from types import SimpleNamespace

import yaml

from scitex_security.secret._grant_model import GrantSettings

#: A keeper config.yaml with one allow pattern and keys around it.
CONFIG = """\
secret_grants:
  channel: mail
  allow: [cf-dns]
  factors: [code, totp]
  max_ttl: 1h
  max_pending: 1
redact:
  gitleaks_config: /x
"""


def settings_from(text):
    """GrantSettings from config text, with a fixed fake HOME."""
    return GrantSettings.load(config=yaml.safe_load(text), environ={"HOME": "/h"})


#: ``systemctl cat scitex-security-grants.service`` as on the operator's VPS
#: (2026-12-22), plus a drop-in that adds an environment variable.
OLD_UNIT_CAT = """\
# /etc/systemd/system/scitex-security-grants.service
[Unit]
Description=scitex-security grant keeper
# /run/scitex-grants, 0750: only the group can reach the socket.

[Service]
Type=simple
User=scitex-grants
Group=scitex-grants
RuntimeDirectory=scitex-grants
RuntimeDirectoryMode=0750
ExecStart=/opt/scitex-grants/venv/bin/scitex-security secret serve-grants --socket /run/scitex-grants/keeper.sock --socket-mode 660
ReadWritePaths=/var/lib/scitex-grants

[Install]
WantedBy=multi-user.target

# /etc/systemd/system/scitex-security-grants.service.d/override.conf
[Service]
Environment="PW_GPG=/usr/bin/gpg"
"""

NEW_UNIT_CAT = """\
# /etc/systemd/system/scitex-security-keeper.service
[Service]
User=scitex-security
Group=scitex-grants
ExecStart=/opt/scitex-security/venv/bin/scitex-security secret serve-grants --socket=/run/scitex-security/keeper.sock
"""


class Runner:
    """Answers ``systemctl cat UNIT`` from a dict and records every call."""

    def __init__(self, units=None, answers=None):
        self.units = units or {}
        self.answers = answers or {}
        self.calls = []

    def __call__(self, argv):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:3] == ["systemctl", "cat", "--no-pager"]:
            text = self.units.get(argv[3])
            return (0, text) if text else (1, "")
        return self.answers.get(tuple(argv), (0, ""))


def pw_lookup(homes):
    """``pwd.getpwnam`` over a {user: home} dict."""

    def getpwnam(name):
        if name not in homes:
            raise KeyError(name)
        return SimpleNamespace(pw_name=name, pw_dir=homes[name])

    return getpwnam


# EOF
