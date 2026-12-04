"""scitex_security.secret._store: store resolution, "did you mean", -y, listing.

Real gpg in a throwaway keyring, store and recipient repo (see
_secret_fixtures.py); no mocks; dummy secrets only. A test that checks several
facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import os

import pytest
from _secret_fixtures import (  # noqa: F401
    _err,
    populated,
    pw,  # noqa: F401  (fixture)
)

from scitex_security.secret import candidate_stores, encrypt, list_targets, rank_targets


def test_miss_exits_1_with_empty_stdout_and_suggestion(populated):
    # Arrange
    query = "ywatanabe"
    # Act
    r = populated.get(query)
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "Target 'ywatanabe' not found." in _err(r),
        "did you mean: ywatanabe@example.invalid.gpg" in _err(r),
        "add -y to accept it" in _err(r),
        "bash-config-0123abcd" in _err(r),
    ) == (1, b"", True, True, True, False)


def test_miss_suggestions_include_noise_with_a(populated):
    # Arrange
    query = "0123abcd"
    # Act
    r = populated.get(query, "-a")
    # Assert
    assert "did you mean: bash-config-0123abcd.gpg" in _err(r)


def test_typo_gets_a_close_spelling_suggestion(populated):
    # Arrange
    query = "ywatnabe"
    # Act
    r = populated.get(query)
    # Assert
    assert (r.returncode, "did you mean: ywatanabe@example.invalid.gpg" in _err(r)) == (
        1,
        True,
    )


def test_y_never_accepts_a_mere_close_spelling(populated):
    # Arrange
    query = "ywatnabe"
    # Act
    r = populated.get(query, "-y")
    # Assert
    assert (r.returncode, r.stdout) == (1, b"")


def test_y_accepts_a_unique_substring_match(populated):
    # Arrange
    query = "ywatanabe"
    # Act
    r = populated.get(query, "-y")
    # Assert
    assert (r.stdout, "using ywatanabe@example.invalid.gpg" in _err(r)) == (
        b"dummy-ywatanabe@example.invalid",
        True,
    )


def test_y_refuses_an_ambiguous_match(populated):
    # Arrange
    query = "example.invalid"
    # Act
    r = populated.get(query, "-y")
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "3 targets contain 'example.invalid'" in _err(r),
    ) == (
        1,
        b"",
        True,
    )


def test_case_only_miss_is_not_used_silently(populated):
    # Arrange
    query = "ADMIN"
    # Act
    r = populated.get(query)
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "did you mean: admin@example.invalid.gpg" in _err(r),
    ) == (
        1,
        b"",
        True,
    )


@pytest.mark.parametrize("target", ["../etc/passwd", "/etc/passwd", "a/../b.gpg", ".."])
def test_decrypt_refuses_path_traversal(pw, target):
    # Arrange
    pw.put("svc.gpg", b"dummy")
    # Act
    r = pw.get(target)
    # Assert
    assert (r.returncode, r.stdout, "bad target" in _err(r)) == (1, b"", True)


def test_list_hides_noise_and_writes_stderr_only(populated):
    # Arrange
    args = ("list",)
    # Act
    r = populated.cli(*args)
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "admin@example.invalid.gpg" in _err(r),
        "bash-config-0123abcd" in _err(r),
        "2 bash-config/bash-archive hidden" in _err(r),
    ) == (0, b"", True, False, True)


def test_list_a_shows_noise(populated):
    # Arrange
    args = ("list", "-a")
    # Act
    r = populated.cli(*args)
    # Assert
    assert "bash-config-0123abcd.gpg" in _err(r)


def test_list_pattern_filters_case_insensitively(populated):
    # Arrange
    args = ("list", "WATA")
    # Act
    r = populated.cli(*args)
    # Assert
    assert (
        "ywatanabe@example.invalid.gpg" in _err(r),
        "admin@example.invalid.gpg" in _err(r),
    ) == (True, False)


def test_list_pattern_without_hit_suggests(populated):
    # Arrange
    args = ("list", "ywatnabe")
    # Act
    r = populated.cli(*args)
    # Assert
    assert "did you mean: ywatanabe@example.invalid.gpg" in _err(r)


def test_list_without_any_store_fails(pw):
    # Arrange
    args = ("list",)
    # Act
    r = pw.cli(*args)
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "No password store with targets found." in _err(r),
    ) == (
        1,
        b"",
        True,
    )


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


def test_api_list_targets_hides_noise(pw):
    # Arrange
    encrypt("a.gpg", b"dummy")
    encrypt("bash-config-00.gpg", b"dummy")
    # Act
    (listing,) = list_targets()
    # Assert
    assert (listing.shown, listing.total, listing.hidden_noise) == (["a.gpg"], 2, 1)
