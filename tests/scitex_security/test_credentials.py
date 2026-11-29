#!/usr/bin/env python3
"""Tests for scitex_security.credentials — local password-store operations.

All tests run GPG for real against a throwaway keyring (``GNUPGHOME`` in a
tmp dir), so no mocks or fakes are needed. Secrets here are throwaway test
strings, never real credentials.
"""

import os
import shutil
import stat
import subprocess

import pytest
from click.testing import CliRunner

from scitex_security.cli import main
from scitex_security.credentials import (
    CredentialsError,
    decrypt_secret,
    encrypt_secret,
    list_targets,
    validate_target,
)

pytestmark = pytest.mark.skipif(
    shutil.which("gpg") is None, reason="gpg is not installed"
)


@pytest.fixture(scope="module")
def keyring(tmp_path_factory):
    """Throwaway GNUPGHOME with one generated key; yields env + fingerprint."""
    home = tmp_path_factory.mktemp("gnupg")
    os.chmod(home, 0o700)
    env = dict(os.environ, GNUPGHOME=str(home))
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "cred-test <cred-test@localhost>",
            "rsa3072",
            "sign,encrypt",
            "never",
        ],
        env=env,
        capture_output=True,
        check=True,
    )
    proc = subprocess.run(
        ["gpg", "--with-colons", "--fingerprint", "cred-test"],
        env=env,
        capture_output=True,
        check=True,
    )
    fingerprint = next(
        line.split(":")[9]
        for line in proc.stdout.decode().splitlines()
        if line.startswith("fpr:")
    )
    subprocess.run(
        ["gpg", "--armor", "--export", fingerprint],
        env=env,
        capture_output=True,
        check=True,
    )
    return env, fingerprint


@pytest.fixture()
def store_env(tmp_path, keyring):
    """Isolated store + recipients dir + GNUPGHOME for one test.

    PA-306 §3 no-mocks: hand-rolled env save/restore (no monkeypatch).
    """
    # Arrange
    env, fingerprint = keyring
    store = tmp_path / "pw"
    recipients = tmp_path / "recipients" / "testhost"
    recipients.mkdir(parents=True)
    (recipients / "fingerprint").write_text(fingerprint + "\n")
    export = subprocess.run(
        ["gpg", "--armor", "--export", fingerprint],
        env=env,
        capture_output=True,
        check=True,
    )
    (recipients / "public.asc").write_bytes(export.stdout)
    saved = {
        name: os.environ.get(name)
        for name in ("GNUPGHOME", "PW_DIR", "SCITEX_RECIPIENTS_DIR")
    }
    os.environ["GNUPGHOME"] = env["GNUPGHOME"]
    os.environ["PW_DIR"] = str(store)
    os.environ["SCITEX_RECIPIENTS_DIR"] = str(recipients.parent)
    try:
        yield store
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


class TestValidateTarget:
    def test_bare_gpg_name_passes(self):
        assert validate_target("name.gpg") == "name.gpg"

    def test_traversal_refused(self):
        with pytest.raises(CredentialsError):
            validate_target("../evil.gpg")

    def test_absolute_refused(self):
        with pytest.raises(CredentialsError):
            validate_target("/tmp/evil.gpg")

    def test_bad_extension_refused(self):
        with pytest.raises(CredentialsError):
            validate_target("name.txt")


class TestRoundTrip:
    def test_exact_bytes_with_trailing_newline(self, store_env):
        secret = b"s3cret-p@ss\nwith-newline\n"
        result = encrypt_secret(secret, "t1.gpg")
        assert result["round_trip"] == "round-trip verified"
        assert decrypt_secret("t1.gpg") == secret

    def test_binary_with_nul_byte(self, store_env):
        secret = b"a\x00b\xff\n"
        encrypt_secret(secret, "t2.gpg")
        assert decrypt_secret("t2.gpg") == secret

    def test_ciphertext_is_owner_only(self, store_env):
        encrypt_secret(b"x", "t3.gpg")
        assert _mode(store_env / "t3.gpg") == 0o600

    def test_overwrite_needs_flag(self, store_env):
        encrypt_secret(b"first", "t4.gpg")
        with pytest.raises(CredentialsError):
            encrypt_secret(b"second", "t4.gpg")
        result = encrypt_secret(b"second", "t4.gpg", overwrite=True)
        assert result["round_trip"] == "round-trip verified"
        assert decrypt_secret("t4.gpg") == b"second"

    def test_empty_secret_refused(self, store_env):
        with pytest.raises(CredentialsError):
            encrypt_secret(b"", "tempty.gpg")

    def test_oversize_refused(self, store_env):
        with pytest.raises(CredentialsError):
            encrypt_secret(b"x" * (8 * 1024 * 1024 + 1), "tbig.gpg")

    def test_missing_target(self, store_env):
        with pytest.raises(CredentialsError):
            decrypt_secret("nope.gpg")

    def test_list_targets(self, store_env):
        encrypt_secret(b"a", "b.gpg")
        encrypt_secret(b"c", "a.gpg")
        assert list_targets() == ["a.gpg", "b.gpg"]


class TestCli:
    def test_encrypt_decrypt_list_round_trip(self, store_env):
        runner = CliRunner()
        enc = runner.invoke(
            main, ["credentials", "encrypt", "-t", "c1.gpg"], input="cli-secret\n"
        )
        assert enc.exit_code == 0, enc.output
        dec = runner.invoke(main, ["credentials", "decrypt", "-t", "c1.gpg"])
        assert dec.exit_code == 0, dec.output
        assert dec.output == "cli-secret\n"
        listed = runner.invoke(main, ["credentials", "list", "--json"])
        assert listed.exit_code == 0
        assert '"c1.gpg"' in listed.output

    def test_encrypt_existing_needs_yes(self, store_env):
        runner = CliRunner()
        first = runner.invoke(
            main, ["credentials", "encrypt", "-t", "c2.gpg"], input="one"
        )
        assert first.exit_code == 0, first.output
        second = runner.invoke(
            main, ["credentials", "encrypt", "-t", "c2.gpg"], input="two"
        )
        assert second.exit_code == 2
        third = runner.invoke(
            main, ["credentials", "encrypt", "-t", "c2.gpg", "-y"], input="two"
        )
        assert third.exit_code == 0, third.output

    def test_decrypt_missing_exits_two(self, store_env):
        result = CliRunner().invoke(main, ["credentials", "decrypt", "-t", "ghost.gpg"])
        assert result.exit_code == 2

    def test_unknown_option_rejected(self, store_env):
        result = CliRunner().invoke(
            main, ["credentials", "encrypt", "-t", "c3.gpg", "-p", "nope"]
        )
        assert result.exit_code != 0
