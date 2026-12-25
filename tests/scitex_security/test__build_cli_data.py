#!/usr/bin/env python3
"""The wheel carries the CLI audit dictionary of this repository."""

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SOURCE = REPO / ".scitex" / "dev" / "cli-audit-dict.yaml"


def _build(build_lib, editable):
    pytest.importorskip("setuptools")
    from setuptools import Distribution

    path = REPO / "src" / "scitex_security" / "_build_cli_data.py"
    spec = importlib.util.spec_from_file_location("_build_cli_data_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    command = module.BuildCliData(Distribution({"packages": []}))
    command.build_lib = str(build_lib)
    command.editable_mode = editable
    command.ensure_finalized()
    command.run()
    return build_lib / "scitex_security" / "_cli_audit_dict.yaml"


def test_build_copies_the_dictionary_unchanged(tmp_path):
    # Arrange
    # Act
    built = _build(tmp_path / "lib", editable=False)
    # Assert
    assert built.read_bytes() == SOURCE.read_bytes()


def test_editable_install_writes_no_second_copy(tmp_path):
    # Arrange
    # Act
    built = _build(tmp_path / "lib", editable=True)
    # Assert
    assert not built.exists()


def test_source_archive_includes_the_dictionary():
    # Arrange
    manifest = REPO / "MANIFEST.in"
    # Act
    lines = manifest.read_text().splitlines()
    # Assert
    assert "include .scitex/dev/cli-audit-dict.yaml" in lines
