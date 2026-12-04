"""The Python API and pure helpers of scitex_security.secret (real gpg, no mocks)."""

from __future__ import annotations

import os
import stat
import subprocess

import pytest

from scitex_security.secret import (
    SecretError,
    bash_quote,
    candidate_stores,
    decrypt,
    encrypt,
    list_targets,
    rank_targets,
    recipients,
)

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


@pytest.mark.parametrize(
    "query,expected",
    [
        ("scitex", [(0, "scitex.gpg"), (1, "scitex-admin.gpg")]),
        ("admin", [(1, "admin@x.gpg"), (2, "scitex-admin.gpg")]),
        ("admn", [(3, "admin@x.gpg"), (3, "scitex-admin.gpg")]),
        ("zzzzzz", []),
    ],
)
def test_rank_targets_orders_by_tier(query, expected):
    # Arrange
    names = ["scitex.gpg", "scitex-admin.gpg", "admin@x.gpg"]
    # Act
    ranked = rank_targets(query, names, 5)
    # Assert
    assert ranked == expected


def test_explicit_pw_dir_is_exclusive(tmp_path):
    # Arrange
    env = {
        "PW_DIR": str(tmp_path / "s"),
        "HOME": str(tmp_path),
        "SCITEX_SECURITY_SECRET_FALLBACK_STORES": "/elsewhere",
    }
    # Act
    stores = candidate_stores(env)
    # Assert
    assert stores == [tmp_path / "s"]


def test_fallback_stores_follow_home_store(tmp_path):
    # Arrange
    env = {
        "HOME": str(tmp_path),
        "SCITEX_SECURITY_SECRET_FALLBACK_STORES": os.pathsep.join(["/fb1", "/fb2"]),
    }
    # Act
    stores = candidate_stores(env)
    # Assert
    assert [str(s) for s in stores] == [str(tmp_path / ".pw"), "/fb1", "/fb2"]


def test_api_round_trip_returns_exact_bytes(pw):
    # Arrange
    value = b"\x00dummy-api\n"
    # Act
    encrypt("api.gpg", value)
    # Assert
    assert decrypt("api.gpg") == value


def test_api_encrypt_result_names_recipients_and_round_trip(pw):
    # Arrange
    value = b"dummy"
    # Act
    result = encrypt("api.gpg", value)
    # Assert
    assert (result.path, result.n_recipients, result.round_trip, result.source) == (
        pw.store / "api.gpg",
        2,
        True,
        "bytes",
    )


def test_api_decrypt_out_returns_a_0600_path(pw):
    # Arrange
    encrypt("api.gpg", b"dummy-out")
    d = pw.root / "priv"
    d.mkdir(mode=0o700)
    # Act
    path = decrypt("api.gpg", out=d / "o")
    # Assert
    assert (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) == (
        b"dummy-out",
        0o600,
    )


def _notes_of_miss(target):
    try:
        decrypt(target)
    except SecretError as exc:
        return exc.notes
    return None


def test_api_miss_raises_with_suggestions(pw):
    # Arrange
    encrypt("service@example.invalid.gpg", b"dummy")
    # Act
    notes = _notes_of_miss("service")
    # Assert
    assert "  did you mean: service@example.invalid.gpg" in (notes or [])


def test_api_recipients_are_validated_and_listed(pw):
    # Arrange
    expected = [pw.keyring["pubs"]["host1"][0], pw.keyring["pubs"]["host2"][0]]
    # Act
    found = [r.fingerprint for r in recipients()]
    # Assert
    assert found == expected


def test_api_list_targets_hides_noise(pw):
    # Arrange
    encrypt("a.gpg", b"dummy")
    encrypt("bash-config-00.gpg", b"dummy")
    # Act
    (listing,) = list_targets()
    # Assert
    assert (listing.shown, listing.total, listing.hidden_noise) == (["a.gpg"], 2, 1)
