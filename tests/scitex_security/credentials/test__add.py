"""credentials add: one new manifest entry, delta rule (Python + host), checks, flow, no bypass."""

from __future__ import annotations

import hashlib
import inspect
import json
import subprocess
from dataclasses import replace

import pytest
from conftest import RecordingInstall, dummy_sign, encrypt

from scitex_security._rotate._common import Abort
from scitex_security._rotate._install import DELTA_CHECK, render_installer
from scitex_security.credentials import (
    add_ciphertext,
    manifest_add_entry,
    manifest_delta_is_new,
)

NAME = "backup-repo.gpg"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- manifest_add_entry ------------------------------------------------------


def test_add_entry_adds_exactly_one_payload(manifest_doc):
    # Arrange
    before = set(manifest_doc["payloads"])
    # Act
    after = json.loads(
        manifest_add_entry(
            manifest_doc, NAME, "d" * 64, "secret_value", "2026-12-25-new"
        )
    )
    # Assert
    assert set(after["payloads"]) - before == {NAME}


def test_add_entry_records_hash_and_kind(manifest_doc):
    # Arrange
    sha = "d" * 64
    # Act
    after = json.loads(
        manifest_add_entry(manifest_doc, NAME, sha, "secret_value", "2026-12-25-new")
    )
    # Assert
    assert after["payloads"][NAME] == {"ciphertext_sha256": sha, "kind": "secret_value"}


def test_add_entry_bumps_the_generation(manifest_doc):
    # Arrange
    generation = "20261205-backup-repo-add"
    # Act
    after = json.loads(
        manifest_add_entry(manifest_doc, NAME, "d" * 64, "secret_value", generation)
    )
    # Assert
    assert after["generation"] == generation


@pytest.mark.parametrize(
    "name,sha,kind,generation",
    [
        ("owner@example.org.gpg", "d" * 64, "secret_value", "2026-12-25-new"),
        ("../evil.gpg", "d" * 64, "secret_value", "2026-12-25-new"),
        ("dir/evil.gpg", "d" * 64, "secret_value", "2026-12-25-new"),
        ("not-gpg.txt", "d" * 64, "secret_value", "2026-12-25-new"),
        (NAME, "d" * 64, "shell_config", "2026-12-25-new"),
        (NAME, "d" * 64, "", "2026-12-25-new"),
        (NAME, "D" * 64, "secret_value", "2026-12-25-new"),
        ("Owner@example.org.gpg", "d" * 64, "secret_value", "2026-12-25-new"),
        (NAME, "d" * 64, "secret_value", "2026-11-27-old"),
        (NAME, "d" * 64, "secret_value", ""),
    ],
    ids=[
        "already-present",
        "path-traversal",
        "subdirectory",
        "not-gpg",
        "shell-config",
        "no-kind",
        "bad-sha",
        "same-name-in-another-case",
        "same-generation",
        "no-generation",
    ],
)
def test_add_entry_refuses_bad_requests(manifest_doc, name, sha, kind, generation):
    # Arrange
    call = lambda: manifest_add_entry(manifest_doc, name, sha, kind, generation)  # noqa: E731
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected):
        call()


# --- delta rule (Python and the per-host installer script agree) ------------


def _candidate(doc):
    return json.loads(
        manifest_add_entry(doc, NAME, "d" * 64, "secret_value", "2026-12-25-new")
    )


def _host_rule(tmp_path, installed, candidate, mode="new", name=NAME) -> int:
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(installed))
    b.write_text(json.dumps(candidate))
    return subprocess.run(
        ["python3", "-I", "-c", DELTA_CHECK, str(a), str(b), mode, name],
        capture_output=True,
    ).returncode


def test_delta_accepts_a_single_new_entry(manifest_doc):
    # Arrange
    candidate = _candidate(manifest_doc)
    # Act
    ok = manifest_delta_is_new(manifest_doc, candidate, NAME)
    # Assert
    assert ok is True


def test_host_rule_accepts_a_single_new_entry(manifest_doc, tmp_path):
    # Arrange
    candidate = _candidate(manifest_doc)
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate)
    # Assert
    assert rc == 0


def _tampered(doc, how):
    out = _candidate(doc)
    if how == "second-new-entry":
        out["payloads"]["evil.gpg"] = {
            "ciphertext_sha256": "e" * 64,
            "kind": "secret_value",
        }
    elif how == "existing-changed":
        out["payloads"]["ref@example.org.gpg"]["ciphertext_sha256"] = "e" * 64
    elif how == "existing-removed":
        del out["payloads"]["owner@example.org.gpg"]
    elif how == "shell-config-kind":
        out["payloads"][NAME]["kind"] = "shell_config"
    elif how == "same-generation":
        out["generation"] = doc["generation"]
    elif how == "schema-changed":
        out["schema_version"] = 2
    elif how == "nothing-added":
        del out["payloads"][NAME]
    return out


TAMPERS = [
    "second-new-entry",
    "existing-changed",
    "existing-removed",
    "shell-config-kind",
    "same-generation",
    "schema-changed",
    "nothing-added",
]


@pytest.mark.parametrize("how", TAMPERS)
def test_delta_refuses_anything_more(manifest_doc, how):
    # Arrange
    candidate = _tampered(manifest_doc, how)
    # Act
    ok = manifest_delta_is_new(manifest_doc, candidate, NAME)
    # Assert
    assert ok is False


@pytest.mark.parametrize("how", TAMPERS)
def test_host_rule_refuses_anything_more(manifest_doc, tmp_path, how):
    # Arrange
    candidate = _tampered(manifest_doc, how)
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate)
    # Assert
    assert rc == (3 if how == "same-generation" else 1)


def test_host_rule_add_mode_is_unchanged_for_rotate(manifest_doc, tmp_path):
    # Arrange -- rotate's "add" keeps the generation; a bumped one is not "add"
    candidate = _candidate(manifest_doc)
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate, mode="add")
    # Assert
    assert rc == 1


def test_installer_renders_new_mode(fleet):
    # Arrange
    cfg = fleet["cfg"]
    # Act
    script = render_installer(
        cfg, NAME, NAME, "a" * 64, "b" * 64, mode="new", reference=cfg.reference_payload
    )
    # Assert
    assert "MODE=new" in script and "REF=ref@example.org.gpg" in script


# --- the add flow -------------------------------------------------------------


def _run_add(fleet, keys, tmp_path, *, confirm=lambda prompt: "install", **kw):
    cipher = encrypt(keys, "host", b"new-repository-password\n")
    path = tmp_path / NAME
    path.write_bytes(cipher)
    install = kw.pop("install", RecordingInstall())
    rc = add_ciphertext(
        fleet["cfg"],
        NAME,
        path,
        kw.pop("sha", _sha(cipher)),
        confirm=confirm,
        gnupghome=str(keys["base"] / "host"),
        signer_available=kw.pop("signer_available", lambda cfg: True),
        sign=dummy_sign(keys),
        install=install,
        **kw,
    )
    return {"rc": rc, "cipher": cipher, "install": install, **fleet}


@pytest.fixture
def added(fleet, keys, tmp_path):
    return _run_add(fleet, keys, tmp_path)


def test_add_returns_success(added):
    # Arrange
    rc = added["rc"]
    # Act
    ok = rc == 0
    # Assert
    assert ok


def test_add_ships_manifest_signature_ciphertext_and_installer(added):
    # Arrange
    call = added["install"].calls[0]
    # Act
    files = call["files"]
    # Assert
    assert files == ["manifest.json", "manifest.json.sig", NAME, "install_on_host.sh"]


def test_add_signed_manifest_holds_the_new_entry(added):
    # Arrange
    work = added["install"].calls[0]["work"]
    # Act
    doc = json.loads((work / "manifest.json").read_text())
    # Assert
    assert doc["payloads"][NAME]["ciphertext_sha256"] == _sha(added["cipher"])


def test_add_signature_verifies_with_the_issuer_keyring(added, keys):
    # Arrange
    work = added["install"].calls[0]["work"]
    # Act
    proc = subprocess.run(
        [
            "gpgv",
            "--keyring",
            str(keys["base"] / "issuer.gpg"),
            str(work / "manifest.json.sig"),
            str(work / "manifest.json"),
        ],
        capture_output=True,
    )
    # Assert
    assert proc.returncode == 0


def test_add_installer_runs_in_new_mode(added):
    # Arrange
    work = added["install"].calls[0]["work"]
    # Act
    script = (work / "install_on_host.sh").read_text()
    # Assert
    assert "MODE=new" in script and "REF=ref@example.org.gpg" in script


def test_add_logs_the_typed_confirmation(added):
    # Arrange
    lines = (added["runtime"] / "decisions.jsonl").read_text().splitlines()
    # Act
    decisions = [
        (json.loads(x)["decision"], json.loads(x).get("confirmed_by")) for x in lines
    ]
    # Assert
    assert decisions == [("install", "typed"), ("installed", None)]


def test_add_never_writes_the_value(added):
    # Arrange
    texts = [p.read_bytes() for p in added["runtime"].rglob("*") if p.is_file()]
    # Act
    leaked = [t for t in texts if b"new-repository-password" in t]
    # Assert
    assert leaked == []


def test_add_declined_confirmation_installs_nothing(fleet, keys, tmp_path):
    # Arrange
    install = RecordingInstall()
    # Act
    try:
        _run_add(fleet, keys, tmp_path, confirm=lambda prompt: "yes", install=install)
    except Abort:
        pass
    # Assert
    assert install.calls == []


def test_add_dry_run_signs_and_installs_nothing(fleet, keys, tmp_path):
    # Arrange
    install = RecordingInstall()
    # Act
    _run_add(fleet, keys, tmp_path, dry_run=True, install=install)
    # Assert
    assert install.calls == []


def test_add_refuses_without_the_signing_key(fleet, keys, tmp_path):
    # Arrange
    install = RecordingInstall()
    # Act
    call = lambda: _run_add(  # noqa: E731
        fleet, keys, tmp_path, signer_available=lambda cfg: False, install=install
    )
    # Assert
    with pytest.raises(Abort, match="controller"):
        call()


def test_add_refuses_a_hash_mismatch(fleet, keys, tmp_path):
    # Arrange
    sha = "0" * 64
    # Act
    call = lambda: _run_add(fleet, keys, tmp_path, sha=sha)  # noqa: E731
    # Assert
    with pytest.raises(Abort, match="pinned"):
        call()


def test_add_refuses_an_unapprovable_kind(fleet, keys, tmp_path):
    # Arrange
    kind = "shell_config"
    # Act
    call = lambda: _run_add(fleet, keys, tmp_path, kind=kind)  # noqa: E731
    # Assert
    with pytest.raises(Abort, match="kind"):
        call()


def test_add_refuses_a_kind_that_could_not_be_changed_later(fleet, keys, tmp_path):
    # Arrange
    fleet["cfg"] = replace(fleet["cfg"], approvable_kinds=["email_value"])
    # Act
    call = lambda: _run_add(fleet, keys, tmp_path)  # noqa: E731
    # Assert
    with pytest.raises(Abort, match="approvable_kinds"):
        call()


def test_add_refuses_a_shell_payload_name(fleet):
    # Arrange
    name = "bash-config-ffffffffffffffffffffffff.gpg"
    # Act
    call = lambda: add_ciphertext(fleet["cfg"], name, "unused", "f" * 64)  # noqa: E731
    # Assert
    with pytest.raises(Abort, match="shell payload name"):
        call()


def test_add_reports_a_failed_host(fleet, keys, tmp_path):
    # Arrange
    install = RecordingInstall("FAIL")
    # Act
    result = _run_add(fleet, keys, tmp_path, install=install)
    # Assert
    assert result["rc"] == 1


# --- no bypass ----------------------------------------------------------------


def test_add_has_no_yes_parameter():
    # Arrange
    params = inspect.signature(add_ciphertext).parameters
    # Act
    names = set(params)
    # Assert
    assert "yes" not in names


def test_add_cli_has_no_yes_flag():
    # Arrange
    from scitex_security.credentials._cli import credentials_group

    # Act
    flags = {opt for p in credentials_group.commands["add"].params for opt in p.opts}
    # Assert
    assert flags.isdisjoint({"--yes", "-y", "--force", "--no-confirm"})
