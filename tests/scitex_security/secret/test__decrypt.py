"""scitex_security.secret._decrypt: byte-exact output, -o FILE safety, TTY refusal.

Real gpg in a throwaway keyring, store and recipient repo (see
_secret_fixtures.py); no mocks; dummy secrets only. A test that checks several
facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess

import pytest
from _secret_fixtures import (  # noqa: F401
    BINARY,
    _err,
    _mode,
    _run_on_pty,
    populated,
    priv,
    pw,  # noqa: F401  (fixture)
)

from scitex_security.secret import SecretError, decrypt, encrypt


def test_decrypt_keeps_a_trailing_newline(pw):
    # Arrange
    pw.put("svc.gpg", b"dummy-value\n")
    # Act
    r = pw.get("svc.gpg")
    # Assert
    assert (r.returncode, r.stdout) == (0, b"dummy-value\n")


def test_decrypt_is_byte_exact_for_binary_bytes(pw):
    # Arrange
    pw.put("bin.gpg", BINARY)
    # Act
    r = pw.get("bin.gpg")
    # Assert
    assert (r.returncode, r.stdout) == (0, BINARY)


def test_positional_target_decrypts(pw):
    # Arrange
    pw.put("user@example.invalid.gpg", b"dummy-u")
    # Act
    r = pw.cli("decrypt", "user@example.invalid.gpg")
    # Assert
    assert r.stdout == b"dummy-u"


def test_omitted_extension_is_resolved_and_announced(pw):
    # Arrange
    pw.put("user@example.invalid.gpg", b"dummy-u")
    # Act
    r = pw.cli("decrypt", "-t", "user@example.invalid")
    # Assert
    assert (r.stdout, "using user@example.invalid.gpg" in _err(r)) == (b"dummy-u", True)


def test_no_target_is_a_usage_error(pw):
    # Arrange
    args = ("decrypt",)
    # Act
    r = pw.cli(*args)
    # Assert
    assert (r.returncode, r.stdout, "No target given." in _err(r)) == (2, b"", True)


def test_out_creates_a_fresh_0600_file_and_prints_only_the_path(pw, priv):
    # Arrange
    out = priv / "a.secret"
    # Act
    r = pw.get("svc.gpg", "-o", str(out))
    # Assert
    assert (
        r.returncode,
        r.stdout,
        out.read_bytes(),
        _mode(out),
        sorted(p.name for p in priv.iterdir()),
    ) == (0, f"{out}\n".encode(), b"dummy-svc\n", 0o600, ["a.secret"])


def test_out_prints_the_bash_quoted_shred_hint_once_on_stderr(pw, priv):
    # Arrange
    out = priv / "a b'$x.secret"
    quoted = subprocess.run(
        ["bash", "-c", 'printf %q "$1"', "_", str(out)], capture_output=True, check=True
    ).stdout.decode()
    # Act
    r = pw.get("svc.gpg", "-o", str(out))
    # Assert
    assert [ln for ln in _err(r).splitlines() if "shred -u" in ln] == [
        f"Remove when done / 使用後に削除: shred -u -- {quoted}"
    ]


def test_out_never_clobbers_an_existing_file(pw, priv):
    # Arrange
    out = priv / "a.secret"
    out.write_bytes(b"keep")
    # Act
    r = pw.get("svc.gpg", "-o", str(out))
    # Assert
    assert (r.returncode, r.stdout, "already exists" in _err(r), out.read_bytes()) == (
        1,
        b"",
        True,
        b"keep",
    )


def test_out_refuses_a_dangling_symlink_without_following_it(pw, priv):
    # Arrange
    link = priv / "link"
    link.symlink_to(priv / "elsewhere")
    # Act
    r = pw.get("svc.gpg", "-o", str(link))
    # Assert
    assert (r.returncode, r.stdout, (priv / "elsewhere").exists()) == (1, b"", False)


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o722])
def test_out_refuses_a_group_or_world_writable_dir(pw, mode):
    # Arrange
    pw.put("svc.gpg", b"dummy")
    shared = pw.root / "shared"
    shared.mkdir()
    os.chmod(shared, mode)
    # Act
    r = pw.get("svc.gpg", "-o", str(shared / "s"))
    # Assert
    assert (
        r.returncode,
        r.stdout,
        "group/world-writable" in _err(r),
        list(shared.iterdir()),
    ) == (1, b"", True, [])


def test_out_refuses_a_missing_dir(pw):
    # Arrange
    pw.put("svc.gpg", b"dummy")
    # Act
    r = pw.get("svc.gpg", "-o", str(pw.root / "nope" / "s"))
    # Assert
    assert (r.returncode, r.stdout, "does not exist" in _err(r)) == (1, b"", True)


def test_tty_refuses_to_print_the_secret(pw):
    # Arrange
    pw.put("svc.gpg", b"dummy-on-screen")
    # Act
    rc, tty, err = _run_on_pty(pw, "decrypt", "-t", "svc.gpg")
    # Assert
    assert (
        rc,
        b"dummy-on-screen" in tty,
        "REFUSING to print the secret for svc.gpg to a terminal." in err,
        "--force-tty" in err,
    ) == (1, False, True, True)


def test_force_tty_prints_the_secret(pw):
    # Arrange
    pw.put("svc.gpg", b"dummy-on-screen")
    # Act
    rc, tty, _ = _run_on_pty(pw, "decrypt", "-t", "svc.gpg", "--force-tty")
    # Assert
    assert (rc, b"dummy-on-screen" in tty) == (0, True)


def test_tty_miss_still_shows_the_hint(populated):
    # Arrange
    query = "ywatanabe"
    # Act
    rc, _, err = _run_on_pty(populated, "decrypt", "-t", query)
    # Assert
    assert (rc, "did you mean: ywatanabe@example.invalid.gpg" in err) == (1, True)


def test_no_plaintext_staging_is_left_in_tmpdir(pw):
    # Arrange
    pw.put("svc.gpg", BINARY)
    # Act
    pw.get("svc.gpg")
    # Assert
    assert list(pw.tmpdir.iterdir()) == []


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_legacy_ssl_decrypts_byte_exact(pw):
    # Arrange
    pw.store.mkdir(mode=0o700)
    key, pub, plain = (
        pw.store / "legacy.key",
        pw.root / "legacy.pub",
        pw.root / "legacy.plain",
    )
    for args in (
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(key),
        ],
        ["pkey", "-in", str(key), "-pubout", "-out", str(pub)],
    ):
        subprocess.run(["openssl", *args], capture_output=True, check=True)
    key.chmod(0o600)
    plain.write_bytes(b"dummy-legacy\n")
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-encrypt",
            "-pubin",
            "-inkey",
            str(pub),
            "-in",
            str(plain),
            "-out",
            str(pw.store / "legacy.ssl"),
        ],
        capture_output=True,
        check=True,
    )
    # Act
    r = pw.get("legacy.ssl")
    # Assert
    assert (r.returncode, r.stdout, "legacy" in _err(r)) == (0, b"dummy-legacy\n", True)


def test_api_round_trip_returns_exact_bytes(pw):
    # Arrange
    value = b"\x00dummy-api\n"
    # Act
    encrypt("api.gpg", value)
    # Assert
    assert decrypt("api.gpg") == value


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
