"""scitex_security.secret._gpg: the recipient list, packet count, nothing secret on argv.

Real gpg in a throwaway keyring, store and recipient repo (see
_secret_fixtures.py); no mocks; dummy secrets only. A test that checks several
facts of ONE outcome compares them as one tuple.
"""

from __future__ import annotations

import shutil

import pytest
from _secret_fixtures import (  # noqa: F401
    _err,
    _packets,
    priv,
    pw,  # noqa: F401  (fixture)
)

from scitex_security.secret import recipients


def test_packet_count_equals_recipient_count(pw):
    # Arrange
    pw.add_recipient("foreign")  # its secret key is not in this keyring
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy")
    # Assert
    assert (
        r.returncode,
        "encrypting to 3 recipient(s)" in _err(r),
        _packets(pw, pw.store / "svc.gpg"),
    ) == (0, True, 3)


def test_duplicate_fingerprint_counts_once(pw):
    # Arrange
    pw.add_recipient("host1-again", fingerprint=pw.keyring["pubs"]["host1"][0].lower())
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy")
    # Assert
    assert (
        r.returncode,
        "duplicate recipient" in _err(r),
        _packets(pw, pw.store / "svc.gpg"),
    ) == (0, True, 2)


@pytest.mark.parametrize("bad", ["NOTHEX" * 8, "AB" * 10, "A" * 66])
def test_malformed_fingerprint_is_refused(pw, bad):
    # Arrange
    pw.add_recipient("evil", fingerprint=bad, public=False)
    # Act
    r = pw.cli("encrypt", "-t", "svc.gpg", data=b"dummy")
    # Assert
    assert (
        r.returncode,
        "bad fingerprint" in _err(r),
        (pw.store / "svc.gpg").exists(),
    ) == (
        1,
        True,
        False,
    )


def test_recipients_command_prints_host_and_fingerprint(pw):
    # Arrange
    pubs = pw.keyring["pubs"]
    # Act
    r = pw.cli("list-recipients")
    # Assert
    assert (r.returncode, r.stdout.decode().splitlines()) == (
        0,
        [f"{'host1':<22} {pubs['host1'][0]}", f"{'host2':<22} {pubs['host2'][0]}"],
    )


def test_no_secret_reaches_any_gpg_argv(pw):
    # Arrange: a real gpg behind a recorder that appends every argv to a log.
    log = pw.root / "argv.log"
    shim = pw.root / "gpg-recording"
    shim.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$0 $*" >> "{log}"\n'
        f'exec "{shutil.which("gpg")}" "$@"\n'
    )
    shim.chmod(0o700)
    pw.env["PW_GPG"] = str(shim)
    secret = b"dummy-argv-canary-7f3a"
    out = pw.root / "priv"
    out.mkdir(mode=0o700)
    # Act
    pw.cli("encrypt", "-t", "svc.gpg", data=secret)
    printed = pw.get("svc.gpg").stdout
    pw.get("svc.gpg", "-o", str(out / "s"))
    recorded = log.read_bytes()
    # Assert: the positive control proves the recorder saw both directions.
    assert (
        printed,
        b"--encrypt" in recorded,
        b"--decrypt" in recorded,
        secret in recorded,
    ) == (secret, True, True, False)


def test_api_recipients_are_validated_and_listed(pw):
    # Arrange
    expected = [pw.keyring["pubs"]["host1"][0], pw.keyring["pubs"]["host2"][0]]
    # Act
    found = [r.fingerprint for r in recipients()]
    # Assert
    assert found == expected
