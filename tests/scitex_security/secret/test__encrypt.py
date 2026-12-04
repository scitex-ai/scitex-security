"""scitex_security.secret._encrypt: input rules, verification and .bak restore.

Real gpg in a throwaway keyring, store and recipient repo (see
_secret_fixtures.py); no mocks; dummy secrets only. A test that checks several
facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import shutil

import pytest
from _secret_fixtures import (  # noqa: F401
    CAP,
    _err,
    _mode,
    _packets,
    loose_file,
    pw,  # noqa: F401  (fixture)
)

from scitex_security.secret import encrypt


def test_encrypt_writes_armored_0600_ciphertext_in_0700_store(pw):
    # Arrange
    value = b"dummy"
    # Act
    pw.put("svc.gpg", value)
    # Assert
    assert (
        _mode(pw.store / "svc.gpg"),
        _mode(pw.store),
        (pw.store / "svc.gpg").read_bytes().startswith(b"-----BEGIN PGP MESSAGE-----"),
    ) == (0o600, 0o700, True)


def test_encrypt_reports_on_stderr_only(pw):
    # Arrange
    value = b"dummy"
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=value)
    # Assert
    assert (
        r.stdout,
        "encrypting to 2 recipient(s)" in _err(r),
        "round-trip verified" in _err(r),
    ) == (b"", True, True)


@pytest.mark.parametrize("target", ["../x.gpg", "/tmp/x.gpg", "a/b.gpg"])
def test_encrypt_refuses_path_traversal(pw, target):
    # Arrange
    value = b"dummy"
    # Act
    r = pw.cli("encrypt", "-t", target, data=value)
    # Assert
    assert (r.returncode, "bad target" in _err(r)) == (1, True)


def test_zero_recipients_is_refused_and_nothing_written(pw):
    # Arrange
    shutil.rmtree(pw.repo / "src" / ".gnupg.d")
    (pw.repo / "src" / ".gnupg.d").mkdir()
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy")
    # Assert
    assert (
        r.returncode,
        "no recipients found" in _err(r),
        (pw.store / "svc.gpg").exists(),
        (pw.store / "svc.gpg.bak").exists(),
    ) == (1, True, False, False)


def test_zero_recipients_leaves_an_existing_entry_and_no_bak(pw):
    # Arrange
    pw.put("svc.gpg", b"dummy-old")
    shutil.rmtree(pw.repo / "src" / ".gnupg.d")
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy-new")
    # Assert
    assert (r.returncode, (pw.store / "svc.gpg.bak").exists()) == (1, False)


def test_bak_is_restored_when_encryption_fails(pw):
    # Arrange: a recipient published without its public key (and absent from
    # the keyring), so gpg cannot encrypt to it.
    pw.put("svc.gpg", b"dummy-old")
    before = (pw.store / "svc.gpg").read_bytes()
    pw.add_recipient(
        "ghost", fingerprint="0123456789ABCDEF" * 2 + "01234567", public=False
    )
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy-new")
    # Assert
    assert (
        r.returncode,
        (pw.store / "svc.gpg").read_bytes() == before,
        (pw.store / "svc.gpg.bak").exists(),
    ) == (1, True, False)


def test_bak_is_restored_when_a_recipient_is_dropped(pw):
    # Arrange: the primary key and its own encryption subkey listed as two
    # recipients yield ONE session-key packet; the structural check must
    # catch that and put the previous ciphertext back.
    pw.put("svc.gpg", b"dummy-old")
    before = (pw.store / "svc.gpg").read_bytes()
    pw.add_recipient("host1-subkey", fingerprint=pw.keyring["host1_sub"])
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy-new")
    # Assert
    assert (
        r.returncode,
        "a recipient was dropped" in _err(r),
        "restored the previous" in _err(r),
        (pw.store / "svc.gpg").read_bytes() == before,
        (pw.store / "svc.gpg.bak").exists(),
    ) == (1, True, True, True, False)


def test_unverified_new_entry_is_removed(pw):
    # Arrange
    pw.add_recipient("host1-subkey", fingerprint=pw.keyring["host1_sub"])
    # Act
    r = pw.cli("encrypt", "-t", "fresh.gpg", data=b"dummy")
    # Assert
    assert (r.returncode, (pw.store / "fresh.gpg").exists()) == (1, False)


def test_could_not_round_trip_when_host_is_not_a_recipient(pw):
    # Arrange
    shutil.rmtree(pw.repo / "src" / ".gnupg.d")
    pw.add_recipient("foreign")
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy")
    # Assert
    assert (
        r.returncode,
        "COULD-NOT-ROUND-TRIP" in _err(r),
        _packets(pw, pw.store / "svc.gpg"),
    ) == (0, True, 1)


def test_loose_file_is_refused_and_left_unchanged(pw, loose_file):
    # Arrange
    src = loose_file
    # Act
    r = pw.cli("encrypt", "-t", "f.gpg", "-f", str(src))
    # Assert
    assert (
        r.returncode,
        "chmod 600" in _err(r),
        _mode(src),
        (pw.store / "f.gpg").exists(),
    ) == (1, True, 0o644, False)


def test_allow_loose_perms_accepts_the_file(pw, loose_file):
    # Arrange
    src = loose_file
    # Act
    r = pw.cli("encrypt", "-t", "f.gpg", "-f", str(src), "--allow-loose-perms")
    # Assert
    assert (r.returncode, pw.get("f.gpg").stdout) == (0, b"dummy-from-file")


def test_reencrypt_replaces_the_secret_and_drops_the_bak(pw):
    # Arrange
    src = pw.root / "plain"
    src.write_bytes(b"dummy-v1")
    src.chmod(0o600)
    pw.cli("encrypt", "-t", "f.gpg", "-f", str(src))
    src.write_bytes(b"dummy-v2")
    # Act
    r = pw.cli("encrypt", "-t", "f.gpg", "-f", str(src))
    # Assert
    assert (
        r.returncode,
        pw.get("f.gpg").stdout,
        (pw.store / "f.gpg.bak").exists(),
    ) == (
        0,
        b"dummy-v2",
        False,
    )


@pytest.mark.parametrize(
    "argv", [["-p", "dummy"], ["-pdummy"], ["--password=dummy"], ["-p"]]
)
def test_password_flag_is_refused(pw, argv):
    # Arrange
    args = ["encrypt", "-t", "x.gpg", *argv]
    # Act
    r = pw.cli(*args)
    # Assert
    assert (
        r.returncode,
        "visible in ps" in _err(r),
        (pw.store / "x.gpg").exists(),
    ) == (
        2,
        True,
        False,
    )


def test_unexpected_positional_argument_is_refused(pw):
    # Arrange
    args = ["encrypt", "-t", "x.gpg", "dummy-secret"]
    # Act
    r = pw.cli(*args)
    # Assert
    assert (r.returncode, "unexpected argument" in _err(r)) == (2, True)


def test_target_without_gpg_extension_is_refused(pw):
    # Arrange
    args = ["encrypt", "-t", "noext"]
    # Act
    r = pw.cli(*args, data=b"x")
    # Assert
    assert (r.returncode, "try -t noext.gpg" in _err(r)) == (1, True)


def test_legacy_ssl_target_is_refused_for_encrypt(pw):
    # Arrange
    args = ["encrypt", "-t", "old.ssl"]
    # Act
    r = pw.cli(*args, data=b"x")
    # Assert
    assert (r.returncode, "legacy" in _err(r)) == (1, True)


@pytest.mark.parametrize(
    "data,needle",
    [(b"", "empty"), (b"x" * (CAP + 1), "limit")],
    ids=["empty", "oversize"],
)
def test_empty_or_oversize_input_is_refused(pw, data, needle):
    # Arrange
    args = ["encrypt", "-t", "e.gpg"]
    # Act
    r = pw.cli(*args, data=data)
    # Assert
    assert (r.returncode, needle in _err(r), (pw.store / "e.gpg").exists()) == (
        1,
        True,
        False,
    )


def test_new_near_duplicate_lists_similar_names(pw):
    # Arrange
    pw.put("user@example.invalid.gpg", b"dummy")
    # Act
    r = pw.cli("encrypt", "-t", "user.gpg", data=b"dummy")
    # Assert
    assert (
        r.returncode,
        "NEW target" in _err(r),
        "user@example.invalid.gpg" in _err(r),
    ) == (
        0,
        True,
        True,
    )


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
