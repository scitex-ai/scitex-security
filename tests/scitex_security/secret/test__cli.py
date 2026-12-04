"""End-to-end tests of ``scitex-security secret ...`` with REAL gpg round trips.

Each test drives the real CLI in a subprocess against a throwaway keyring,
store and recipient repo (see conftest.py). No mocks; dummy secrets only.
A test that checks several facts of ONE outcome compares them as one tuple,
so a failure still shows every fact side by side.
"""

from __future__ import annotations

import os
import pty
import select
import shutil
import stat
import subprocess
import sys

import pytest

BINARY = b"\x00\x01dummy\xff\xfe\n\x00tail\n"
CAP = 8 * 1024 * 1024


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _packets(pw, path) -> int:
    out = subprocess.run(
        ["gpg", "--batch", "--list-packets", str(path)],
        capture_output=True,
        env=pw.env,
        check=False,
    ).stdout.decode(errors="replace")
    return sum(1 for line in out.splitlines() if "pubkey enc packet" in line)


def _err(r) -> str:
    return r.stderr.decode()


# ------------------------------------------------------------- byte-exactness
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


# --------------------------------------------------------------- misses and -y
@pytest.fixture
def populated(pw):
    for name in (
        "ywatanabe@example.invalid",
        "admin@example.invalid",
        "scitex",
        "support@example.invalid",
        "bash-config-0123abcd",
        "bash-archive-feedbeef",
    ):
        pw.put(f"{name}.gpg", f"dummy-{name}".encode())
    return pw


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


@pytest.mark.parametrize("target", ["../x.gpg", "/tmp/x.gpg", "a/b.gpg"])
def test_encrypt_refuses_path_traversal(pw, target):
    # Arrange
    value = b"dummy"
    # Act
    r = pw.cli("encrypt", "-t", target, data=value)
    # Assert
    assert (r.returncode, "bad target" in _err(r)) == (1, True)


def test_no_target_is_a_usage_error(pw):
    # Arrange
    args = ("decrypt",)
    # Act
    r = pw.cli(*args)
    # Assert
    assert (r.returncode, r.stdout, "No target given." in _err(r)) == (2, b"", True)


# -------------------------------------------------------------------- -o FILE
@pytest.fixture
def priv(pw):
    pw.put("svc.gpg", b"dummy-svc\n")
    d = pw.root / "priv"
    d.mkdir(mode=0o700)
    return d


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


# ---------------------------------------------------------------- TTY refusal
def _run_on_pty(pw, *args):
    """Run the CLI with stdout on a real pseudo-terminal; return (rc, tty bytes, stderr)."""
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [sys.executable, "-m", "scitex_security", "secret", *args],
        stdin=subprocess.DEVNULL,
        stdout=slave,
        stderr=subprocess.PIPE,
        env=pw.env,
    )
    os.close(slave)
    chunks = []
    while True:
        ready, _, _ = select.select([master], [], [], 60)
        if not ready:
            break
        try:
            block = os.read(master, 4096)
        except OSError:
            break
        if not block:
            break
        chunks.append(block)
    _, err = proc.communicate(timeout=60)
    os.close(master)
    return proc.returncode, b"".join(chunks), err.decode()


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


# ------------------------------------------------- recipients and verification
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


def test_recipients_command_prints_host_and_fingerprint(pw):
    # Arrange
    pubs = pw.keyring["pubs"]
    # Act
    r = pw.cli("recipients")
    # Assert
    assert (r.returncode, r.stdout.decode().splitlines()) == (
        0,
        [f"{'host1':<22} {pubs['host1'][0]}", f"{'host2':<22} {pubs['host2'][0]}"],
    )


# --------------------------------------------------------- no secret on argv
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
    pw.put("svc.gpg", secret)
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


# --------------------------------------------------------------- encrypt input
@pytest.fixture
def loose_file(pw):
    src = pw.root / "plain"
    src.write_bytes(b"dummy-from-file")
    src.chmod(0o644)
    return src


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


def test_no_plaintext_staging_is_left_in_tmpdir(pw):
    # Arrange
    pw.put("svc.gpg", BINARY)
    # Act
    pw.get("svc.gpg")
    # Assert
    assert list(pw.tmpdir.iterdir()) == []


# ---------------------------------------------------------------------- list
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


# ------------------------------------------------------------- legacy .ssl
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
