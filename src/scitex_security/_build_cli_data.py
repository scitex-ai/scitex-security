#!/usr/bin/env python3
# File: src/scitex_security/_build_cli_data.py

"""Build step: put the CLI audit dictionary of this repository into the wheel.

The umbrella ``scitex security`` mounts these commands. Its audit reads the
dictionary of the package that owns a command, and only from the installed
wheel (``scitex_security/_cli_audit_dict.yaml``). The one source stays
``.scitex/dev/cli-audit-dict.yaml``.
"""

from pathlib import Path

try:
    from setuptools.command.build_py import build_py
except ImportError as exc:
    raise ImportError("this module is only used while building the package") from exc

SOURCE = ".scitex/dev/cli-audit-dict.yaml"
TARGET = "scitex_security/_cli_audit_dict.yaml"


class BuildCliData(build_py):
    """``build_py`` that also copies the CLI audit dictionary."""

    def run(self) -> None:
        super().run()
        if getattr(self, "editable_mode", False):
            return
        source = Path(__file__).resolve().parents[2] / SOURCE
        target = Path(self.build_lib) / TARGET
        self.mkpath(str(target.parent))
        self.copy_file(str(source), str(target))
