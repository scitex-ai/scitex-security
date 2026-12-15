"""scitex_security.secret._common: bash-compatible quoting of the -o shred hint.

Real gpg in a throwaway keyring, store and recipient repo (see
_secret_fixtures.py); no mocks; dummy secrets only. A test that checks several
facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import os
import subprocess

import pytest
from _secret_fixtures import pw  # noqa: F401  (fixture)

from scitex_security.secret import bash_quote

TRICKY = [
    "plain.secret",
    "a b",
    "it's",
    "$HOME",
    "~start",
    "mid~",
    "#start",
    "mid#",
    "a,b",
    "a\nb",
    "a\tb",
    "a\x01b",
    "back\\slash",
    "",
    "é.secret",
    "x=y",
    "glob*?[]",
]


@pytest.mark.parametrize("text", TRICKY)
def test_bash_quote_matches_real_bash_printf_q(text):
    # Arrange
    expected = subprocess.run(
        ["bash", "-c", 'printf %q "$1"', "_", text],
        capture_output=True,
        check=True,
        env={"LANG": "C.UTF-8", "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    ).stdout.decode()
    # Act
    quoted = bash_quote(text)
    # Assert
    assert quoted == expected
