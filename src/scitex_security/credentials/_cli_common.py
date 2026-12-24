#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/credentials/_cli_common.py

"""Settings, output and options shared by the ``credentials`` commands."""

from __future__ import annotations

from typing import Optional

import click

from .._config import ConfigError
from .._rotate import _common


class _PlainChannel(_common.Channel):
    """Print ``say`` events as plain lines (the rotate worker speaks JSON to its launcher)."""

    def emit(self, event, **fields):  # noqa: D401
        click.echo(fields.get("text") or fields.get("message") or event)


def _settings(config_path: Optional[str], signing: bool = False):
    from .._rotate._launch import RotationConfigError, load_rotate_settings

    try:
        return load_rotate_settings(config_path, signing=signing)
    except (RotationConfigError, ConfigError) as exc:
        raise click.ClickException(str(exc)) from None


_CONFIG = click.option(
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="scitex-security config.yaml (overrides the config chain).",
)


# EOF
