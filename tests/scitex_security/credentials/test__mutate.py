"""credentials put / remove: stdin values, manifest removal, delta rule, flows with throwaway keys."""

from __future__ import annotations

import datetime as _dt
import io
import json
import subprocess

import pytest
from conftest import RecordingInstall, dummy_sign, encrypt, install_manifest

from scitex_security._rotate._common import Abort
from scitex_security._rotate._install import DELTA_CHECK
from scitex_security.credentials import (
    manifest_without,
    put_value,
    read_value_stdin,
    remove_payloads,
)

NAME = "owner@example.org.gpg"


@pytest.mark.parametrize(
    "raw,expected", [(b"abc\n", "abc"), (b"abc\r\n", "abc"), (b"abc", "abc")]
)
def test_read_value_stdin_strips_one_line_ending(raw, expected):
    # Arrange
    stream = io.BytesIO(raw)
    # Act
    value = read_value_stdin(stream)
    # Assert
    assert value == expected


@pytest.mark.parametrize(
    "raw", [b"", b"\n", b"a\nb\n", b"a\0b"], ids=["empty", "blank", "two", "nul"]
)
def test_read_value_stdin_refuses_malformed_input(raw):
    # Arrange
    stream = io.BytesIO(raw)
    # Act
    call = lambda: read_value_stdin(stream)  # noqa: E731
    # Assert
    with pytest.raises(Abort):
        call()


def test_manifest_without_drops_only_the_named_entries(manifest_doc):
    # Arrange
    before = set(manifest_doc["payloads"])
    # Act
    after = set(
        json.loads(
            manifest_without(manifest_doc, [NAME], "2026-12-25-new", ("email_value",))
        )["payloads"]
    )
    # Assert
    assert before - after == {NAME}


@pytest.mark.parametrize(
    "names,generation",
    [
        (["bash-config-0123456789abcdef01234567.gpg"], "2026-12-25-new"),
        (["missing@example.org.gpg"], "2026-12-25-new"),
        ([NAME], "2026-11-27-old"),
    ],
    ids=["shell-config", "missing", "same-generation"],
)
def test_manifest_without_refuses_bad_requests(manifest_doc, names, generation):
    # Arrange
    call = lambda: manifest_without(manifest_doc, names, generation, ("email_value",))  # noqa: E731
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected):
        call()


def _host_rule(tmp_path, installed, candidate, name):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(installed))
    b.write_text(json.dumps(candidate))
    return subprocess.run(
        ["python3", "-I", "-c", DELTA_CHECK, str(a), str(b), "remove", name],
        capture_output=True,
    ).returncode


def test_host_rule_accepts_exactly_the_removal(manifest_doc, tmp_path):
    # Arrange
    candidate = json.loads(
        manifest_without(manifest_doc, [NAME], "2026-12-25-new", ("email_value",))
    )
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate, NAME)
    # Assert
    assert rc == 0


def test_host_rule_refuses_an_unannounced_removal(manifest_doc, tmp_path):
    # Arrange
    candidate = json.loads(
        manifest_without(
            manifest_doc,
            [NAME, "ref@example.org.gpg"],
            "2026-12-25-new",
            ("email_value",),
        )
    )
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate, NAME)
    # Assert
    assert rc == 1


def _remove(fleet, keys, install, **kw):
    return remove_payloads(
        fleet["cfg"], [NAME], yes=True, sign=dummy_sign(keys), install=install, **kw
    )


def test_remove_ships_manifest_without_the_entry(fleet, keys):
    # Arrange
    install = RecordingInstall()
    # Act
    _remove(fleet, keys, install)
    # Assert
    doc = json.loads((install.calls[0]["work"] / "manifest.json").read_text())
    assert NAME not in doc["payloads"]


def test_remove_installer_runs_in_remove_mode(fleet, keys):
    # Arrange
    install = RecordingInstall()
    # Act
    _remove(fleet, keys, install)
    # Assert
    script = (install.calls[0]["work"] / "install_on_host.sh").read_text()
    assert "MODE=remove" in script


def test_remove_refuses_the_reference_payload(fleet, keys):
    # Arrange
    call = lambda: remove_payloads(fleet["cfg"], ["ref@example.org.gpg"], yes=True)  # noqa: E731
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected, match="reference"):
        call()


def test_remove_dry_run_installs_nothing(fleet, keys):
    # Arrange
    install = RecordingInstall()
    # Act
    _remove(fleet, keys, install, dry_run=True)
    # Assert
    assert install.calls == []


def test_second_same_day_removal_gets_a_new_generation(fleet, keys, manifest_doc):
    # Arrange: the first removal is installed, the entry re-added, then removed again
    first = RecordingInstall()
    _remove(
        fleet, keys, first, now=_dt.datetime(2026, 12, 6, 9, 0, tzinfo=_dt.timezone.utc)
    )
    doc = json.loads((first.calls[0]["work"] / "manifest.json").read_text())
    doc["payloads"][NAME] = manifest_doc["payloads"][NAME]
    install_manifest(fleet["trust"], keys, json.dumps(doc).encode())
    second = RecordingInstall()
    # Act
    rc = _remove(
        fleet,
        keys,
        second,
        now=_dt.datetime(2026, 12, 6, 22, 0, tzinfo=_dt.timezone.utc),
    )
    # Assert
    gen = json.loads((second.calls[0]["work"] / "manifest.json").read_text())[
        "generation"
    ]
    assert (rc, gen != doc["generation"]) == (0, True)


def _fake_encrypt(keys):
    """Same contract as _rotate._crypto.encrypt_same_recipients, to the throwaway host key."""

    def encrypt_to_host(cfg, plain, reference):
        return encrypt(keys, "host", plain)

    return encrypt_to_host


def test_put_approves_the_new_ciphertext(fleet, keys):
    # Arrange
    install = RecordingInstall()
    # Act
    rc = put_value(
        fleet["cfg"],
        NAME,
        "brand-new-value",
        yes=True,
        encrypt=_fake_encrypt(keys),
        gnupghome=str(keys["base"] / "host"),
        sign=dummy_sign(keys),
        install=install,
    )
    # Assert
    assert (rc, install.calls[0]["files"][2]) == (0, NAME)


def test_put_never_writes_the_value(fleet, keys):
    # Arrange
    install = RecordingInstall()
    # Act
    put_value(
        fleet["cfg"],
        NAME,
        "brand-new-value-8812",
        yes=True,
        encrypt=_fake_encrypt(keys),
        gnupghome=str(keys["base"] / "host"),
        sign=dummy_sign(keys),
        install=install,
    )
    # Assert
    leaked = [
        p
        for p in fleet["runtime"].rglob("*")
        if p.is_file() and b"brand-new-value-8812" in p.read_bytes()
    ]
    assert leaked == []


def test_put_refuses_a_base_manifest_with_a_wrong_signature(fleet, keys):
    # Arrange
    path = fleet["trust"] / "manifest.json"
    path.write_bytes(path.read_bytes() + b"\n")
    call = lambda: put_value(  # noqa: E731
        fleet["cfg"], NAME, "v", yes=True, encrypt=_fake_encrypt(keys)
    )
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected, match="not signed"):
        call()


def test_put_refuses_an_entry_that_is_not_approvable(fleet, keys):
    # Arrange
    call = lambda: put_value(
        fleet["cfg"],
        "bash-config-0123456789abcdef01234567.gpg",  # noqa: E731
        "v",
        yes=True,
        encrypt=_fake_encrypt(keys),
    )
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected):
        call()
