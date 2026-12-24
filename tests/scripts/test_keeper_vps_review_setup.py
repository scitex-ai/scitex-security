#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: tests/scripts/test_keeper_vps_review_setup.py

"""scripts/keeper-vps-review-setup.sh: what can be proven off the VPS.

The script changes accounts, sshd, the firewall and the keeper config as
root, so its changes are only exercised on a keeper host. Here: it is
shellcheck-clean and parses, and it refuses every malformed input BEFORE
asking for root (exit 2, nothing touched), so a typo on the console never
reaches a system step; well-formed input then stops at the root check.
The script is run for real, as a subprocess.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "keeper-vps-review-setup.sh"
URL = "https://scitex.ai/security/keeper/review/"
KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKj23ZIb66Smx6fZ+xKVooLd04QdPGei+BaOPfAFXr76"
    " review@hub"
)


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(SCRIPT), *args], capture_output=True, text=True, timeout=30
    )


@pytest.fixture
def pubkey(tmp_path):
    path = tmp_path / "hub-review.pub"
    path.write_text(KEY + "\n")
    return path


def test_script_parses_as_valid_bash():
    # Arrange
    argv = ["bash", "-n", str(SCRIPT)]
    # Act
    result = subprocess.run(argv, capture_output=True, text=True)
    # Assert
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_script_is_shellcheck_clean():
    # Arrange
    argv = ["shellcheck", "-x", str(SCRIPT)]
    # Act
    result = subprocess.run(argv, capture_output=True, text=True)
    # Assert
    assert result.returncode == 0, result.stdout


def test_help_names_every_input():
    # Arrange
    inputs = ("PUBKEY_FILE", "SOURCE_ADDR", "APPROVE_URL", "--dry-run")
    # Act
    result = run("--help")
    # Assert
    assert (result.returncode, all(w in result.stdout for w in inputs)) == (0, True)


def test_missing_arguments_are_refused():
    # Arrange
    args = ("--dry-run",)
    # Act
    result = run(*args)
    # Assert
    assert (result.returncode, "usage:" in result.stderr) == (2, True)


@pytest.mark.parametrize(
    "addr, url, user, needle",
    [
        ("scitex.ai", URL, "gr-hub", "SOURCE_ADDR"),
        ("0.0.0.0/0", URL, "gr-hub", "SOURCE_ADDR"),
        ("203.0.113.9/0", URL, "gr-hub", "SOURCE_ADDR"),
        ("203.0.113.9", "http://scitex.ai/security/keeper/review/", "gr-hub", "APPROVE_URL"),
        ("203.0.113.9", 'https://scitex.ai/"x', "gr-hub", "APPROVE_URL"),
        ("203.0.113.9", URL, "Root", "--user"),
        ("203.0.113.9", URL, "gc-hub", "--user"),
    ],
)
def test_malformed_input_is_refused_before_root(pubkey, addr, url, user, needle):
    # Arrange
    args = ("--dry-run", "--user", user, str(pubkey), addr, url)
    # Act
    result = run(*args)
    # Assert
    assert (result.returncode, needle in result.stderr) == (2, True)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 rsa@hub\n",
        KEY + "\n" + KEY + "\n",
        'command="sh" ' + KEY + "\n",
    ],
    ids=["empty", "rsa", "two-keys", "options"],
)
def test_only_one_bare_ed25519_key_is_accepted(tmp_path, content):
    # Arrange
    path = tmp_path / "k.pub"
    path.write_text(content)
    # Act
    result = run("--dry-run", str(path), "203.0.113.9", URL)
    # Assert
    assert (result.returncode, "PUBKEY_FILE" in result.stderr) == (2, True)


@pytest.mark.skipif(
    __import__("os").geteuid() == 0, reason="the root check cannot be seen as root"
)
def test_well_formed_input_then_needs_root(pubkey):
    # Arrange
    args = ("--dry-run", str(pubkey), "203.0.113.9", URL)
    # Act
    result = run(*args)
    # Assert
    assert (result.returncode, "run with sudo" in result.stderr) == (1, True)


# EOF
