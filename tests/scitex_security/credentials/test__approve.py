"""credentials approve: manifest hash replacement, delta rule, ciphertext checks, flow."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import stat
import subprocess

import pytest
from conftest import RecordingInstall, dummy_sign, encrypt

from scitex_security._rotate._common import Abort
from scitex_security._rotate._install import DELTA_CHECK, INSTALLER
from scitex_security.credentials import (
    approve_ciphertext,
    check_ciphertext,
    log_decision,
    manifest_delta_is_replace,
    manifest_replace_hash,
)

NAME = "owner@example.org.gpg"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- manifest_replace_hash -------------------------------------------------


def test_replace_changes_only_the_named_entry(manifest_doc):
    # Arrange
    before = manifest_doc["payloads"]
    # Act
    after = json.loads(
        manifest_replace_hash(manifest_doc, NAME, "d" * 64, "2026-12-25-new")
    )["payloads"]
    # Assert
    assert {k for k in before if before[k] != after[k]} == {NAME}


def test_replace_sets_the_new_hash(manifest_doc):
    # Arrange
    new = "d" * 64
    # Act
    after = json.loads(manifest_replace_hash(manifest_doc, NAME, new, "2026-12-25-new"))
    # Assert
    assert after["payloads"][NAME]["ciphertext_sha256"] == new


def test_replace_bumps_the_generation(manifest_doc):
    # Arrange
    generation = "20261203-owner-approve"
    # Act
    after = json.loads(manifest_replace_hash(manifest_doc, NAME, "d" * 64, generation))
    # Assert
    assert after["generation"] == generation


@pytest.mark.parametrize(
    "name,sha,generation",
    [
        ("bash-config-0123456789abcdef01234567.gpg", "d" * 64, "2026-12-25-new"),
        ("missing@example.org.gpg", "d" * 64, "2026-12-25-new"),
        (NAME, "b" * 64, "2026-12-25-new"),
        (NAME, "d" * 64, "2026-11-27-old"),
        (NAME, "d" * 64, ""),
    ],
    ids=[
        "shell-config",
        "missing",
        "already-approved",
        "same-generation",
        "no-generation",
    ],
)
def test_replace_refuses_bad_requests(manifest_doc, name, sha, generation):
    # Arrange
    call = lambda: manifest_replace_hash(manifest_doc, name, sha, generation)  # noqa: E731
    # Act
    expected = Abort
    # Assert
    with pytest.raises(expected):
        call()


# --- delta rule (Python and the per-host installer script agree) ------------


def _candidate(doc, **change):
    out = json.loads(json.dumps(doc))
    out["generation"] = change.get("generation", "2026-12-25-new")
    out["payloads"][NAME]["ciphertext_sha256"] = "d" * 64
    return out


def _host_rule(tmp_path, installed, candidate, mode="replace", name=NAME) -> int:
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(installed))
    b.write_text(json.dumps(candidate))
    return subprocess.run(
        ["python3", "-I", "-c", DELTA_CHECK, str(a), str(b), mode, name],
        capture_output=True,
    ).returncode


def test_delta_accepts_a_single_replacement(manifest_doc):
    # Arrange
    candidate = _candidate(manifest_doc)
    # Act
    ok = manifest_delta_is_replace(manifest_doc, candidate, NAME)
    # Assert
    assert ok is True


def test_host_rule_accepts_a_single_replacement(manifest_doc, tmp_path):
    # Arrange
    candidate = _candidate(manifest_doc)
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate)
    # Assert
    assert rc == 0


def _tampered(doc, how):
    out = _candidate(doc)
    if how == "added-entry":
        out["payloads"]["evil@example.org.gpg"] = {
            "ciphertext_sha256": "e" * 64,
            "kind": "email_value",
        }
    elif how == "second-change":
        out["payloads"]["ref@example.org.gpg"]["ciphertext_sha256"] = "e" * 64
    elif how == "variable-changed":
        out["payloads"][NAME]["variable"] = "SOMETHING_ELSE"
    elif how == "same-generation":
        out["generation"] = doc["generation"]
    elif how == "schema-changed":
        out["schema_version"] = 2
    return out


TAMPERS = [
    "added-entry",
    "second-change",
    "variable-changed",
    "same-generation",
    "schema-changed",
]


@pytest.mark.parametrize("how", TAMPERS)
def test_delta_refuses_anything_more(manifest_doc, how):
    # Arrange
    candidate = _tampered(manifest_doc, how)
    # Act
    ok = manifest_delta_is_replace(manifest_doc, candidate, NAME)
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


def test_host_rule_add_mode_still_accepts_plus_one(manifest_doc, tmp_path):
    # Arrange
    candidate = json.loads(json.dumps(manifest_doc))
    new = "bash-config-ffffffffffffffffffffffff.gpg"
    candidate["payloads"][new] = {"ciphertext_sha256": "f" * 64, "kind": "shell_config"}
    # Act
    rc = _host_rule(tmp_path, manifest_doc, candidate, mode="add", name=new)
    # Assert
    assert rc == 0


# --- ciphertext checks -------------------------------------------------------


def test_check_ciphertext_accepts_a_good_ciphertext(keys):
    # Arrange
    cipher, reference = encrypt(keys, "host"), encrypt(keys, "host", b"r\n")
    # Act
    result = check_ciphertext(
        NAME, cipher, _sha(cipher), reference, keys["base"] / "host"
    )
    # Assert
    assert result is None


def test_check_ciphertext_refuses_a_hash_mismatch(keys):
    # Arrange
    cipher = encrypt(keys, "host")
    # Act
    call = lambda: check_ciphertext(
        NAME, cipher, "0" * 64, cipher, keys["base"] / "host"
    )  # noqa: E731
    # Assert
    with pytest.raises(Abort, match="pinned"):
        call()


def test_check_ciphertext_refuses_other_recipients(keys):
    # Arrange
    cipher, reference = encrypt(keys, "other"), encrypt(keys, "host")
    # Act
    call = lambda: check_ciphertext(
        NAME,
        cipher,
        _sha(cipher),
        reference,  # noqa: E731
        keys["base"] / "host",
    )
    # Assert
    with pytest.raises(Abort, match="recipient"):
        call()


@pytest.mark.parametrize(
    "value", [b"two\nlines\n", b"\n", b"nul\0byte"], ids=["multiline", "empty", "nul"]
)
def test_check_ciphertext_refuses_a_malformed_value(keys, value):
    # Arrange
    cipher, reference = encrypt(keys, "host", value), encrypt(keys, "host")
    # Act
    call = lambda: check_ciphertext(
        NAME,
        cipher,
        _sha(cipher),
        reference,  # noqa: E731
        keys["base"] / "host",
    )
    # Assert
    with pytest.raises(Abort, match="decrypt"):
        call()


def test_log_decision_is_a_private_json_line(tmp_path):
    # Arrange
    path = tmp_path / "logs" / "decisions.jsonl"
    # Act
    log_decision(path, {"decision": "install", "confirmed_by": "--yes"})
    # Assert
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert (mode, json.loads(path.read_text())["confirmed_by"]) == (0o600, "--yes")


# --- the approve flow ---------------------------------------------------------


@pytest.fixture
def approved(fleet, keys, tmp_path):
    cipher = encrypt(keys, "host", b"new-mailbox-value\n")
    path = tmp_path / NAME
    path.write_bytes(cipher)
    install = RecordingInstall()
    rc = approve_ciphertext(
        fleet["cfg"],
        NAME,
        path,
        _sha(cipher),
        yes=True,
        gnupghome=str(keys["base"] / "host"),
        sign=dummy_sign(keys),
        install=install,
    )
    return {"rc": rc, "cipher": cipher, "install": install, **fleet}


def test_approve_returns_success(approved):
    # Arrange
    rc = approved["rc"]
    # Act
    ok = rc == 0
    # Assert
    assert ok


def test_approve_ships_manifest_signature_ciphertext_and_installer(approved):
    # Arrange
    call = approved["install"].calls[0]
    # Act
    files = call["files"]
    # Assert
    assert files == ["manifest.json", "manifest.json.sig", NAME, "install_on_host.sh"]


def test_approve_signed_manifest_approves_the_new_hash(approved):
    # Arrange
    work = approved["install"].calls[0]["work"]
    # Act
    doc = json.loads((work / "manifest.json").read_text())
    # Assert
    assert doc["payloads"][NAME]["ciphertext_sha256"] == _sha(approved["cipher"])


def test_approve_signature_verifies_with_the_issuer_keyring(approved, keys):
    # Arrange
    work = approved["install"].calls[0]["work"]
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


def test_approve_installer_runs_in_replace_mode(approved):
    # Arrange
    work = approved["install"].calls[0]["work"]
    # Act
    script = (work / "install_on_host.sh").read_text()
    # Assert
    assert "MODE=replace" in script and "REF=ref@example.org.gpg" in script


def test_approve_logs_the_yes_confirmation(approved):
    # Arrange
    lines = (approved["runtime"] / "decisions.jsonl").read_text().splitlines()
    # Act
    decisions = [
        (json.loads(x)["decision"], json.loads(x).get("confirmed_by")) for x in lines
    ]
    # Assert
    assert decisions == [("install", "--yes"), ("installed", None)]


def test_approve_never_writes_the_value(approved):
    # Arrange
    texts = [p.read_bytes() for p in approved["runtime"].rglob("*") if p.is_file()]
    # Act
    leaked = [t for t in texts if b"new-mailbox-value" in t]
    # Assert
    assert leaked == []


def test_approve_dry_run_signs_and_installs_nothing(fleet, keys, tmp_path):
    # Arrange
    cipher = encrypt(keys, "host", b"new-mailbox-value\n")
    (tmp_path / NAME).write_bytes(cipher)
    install = RecordingInstall()
    # Act
    approve_ciphertext(
        fleet["cfg"],
        NAME,
        tmp_path / NAME,
        _sha(cipher),
        dry_run=True,
        gnupghome=str(keys["base"] / "host"),
        sign=dummy_sign(keys),
        install=install,
    )
    # Assert
    assert install.calls == []


def test_approve_declined_confirmation_installs_nothing(fleet, keys, tmp_path):
    # Arrange
    cipher = encrypt(keys, "host", b"new-mailbox-value\n")
    (tmp_path / NAME).write_bytes(cipher)
    install = RecordingInstall()
    # Act
    try:
        approve_ciphertext(
            fleet["cfg"],
            NAME,
            tmp_path / NAME,
            _sha(cipher),
            confirm=lambda prompt: "no",
            gnupghome=str(keys["base"] / "host"),
            sign=dummy_sign(keys),
            install=install,
        )
    except Abort:
        pass
    # Assert
    assert install.calls == []


def test_approve_reports_a_failed_host(fleet, keys, tmp_path):
    # Arrange
    cipher = encrypt(keys, "host", b"new-mailbox-value\n")
    (tmp_path / NAME).write_bytes(cipher)
    # Act
    rc = approve_ciphertext(
        fleet["cfg"],
        NAME,
        tmp_path / NAME,
        _sha(cipher),
        yes=True,
        gnupghome=str(keys["base"] / "host"),
        sign=dummy_sign(keys),
        install=RecordingInstall("FAIL"),
    )
    # Assert
    assert rc == 1


def test_approve_refuses_the_reference_payload_itself(fleet, keys, tmp_path):
    # Arrange
    cipher = encrypt(keys, "host")
    (tmp_path / "ref.gpg").write_bytes(cipher)
    # Act
    call = lambda: approve_ciphertext(
        fleet["cfg"],
        "ref@example.org.gpg",  # noqa: E731
        tmp_path / "ref.gpg",
        _sha(cipher),
        yes=True,
    )
    # Assert
    with pytest.raises(Abort, match="itself"):
        call()


# --- same-day re-approval (regression: generation was YYYYMMDD only) -----------

_FULL_GEN = re.compile(r"\d{8}T\d{6}Z-owner-approve")


def _oldgen_snippet() -> str:
    """The installer's real OLDGEN one-liner (names history/<generation>/ on each host)."""
    line = next(x for x in INSTALLER.splitlines() if x.lstrip().startswith("OLDGEN="))
    return re.search(r"-I -c '(.*)' \"\$T/manifest.json\"", line).group(1)


def _host_installs(fleet, work) -> None:
    """What a PASSing host leaves behind: the bundle's manifest becomes the installed one."""
    for name in ("manifest.json", "manifest.json.sig"):
        (fleet["trust"] / name).write_bytes((work / name).read_bytes())


@pytest.fixture
def approved_twice_same_day(fleet, keys, tmp_path):
    runs = []
    for i, (hh, mm) in enumerate([(9, 15), (21, 40)]):
        cipher = encrypt(keys, "host", f"value-{i}\n".encode())
        path = tmp_path / f"{i}-{NAME}"
        path.write_bytes(cipher)
        install = RecordingInstall()
        rc = approve_ciphertext(
            fleet["cfg"],
            NAME,
            path,
            _sha(cipher),
            yes=True,
            gnupghome=str(keys["base"] / "host"),
            sign=dummy_sign(keys),
            install=install,
            now=_dt.datetime(2026, 12, 6, hh, mm, 0, tzinfo=_dt.timezone.utc),
        )
        work = install.calls[0]["work"]
        doc = json.loads((work / "manifest.json").read_text())
        runs.append({"rc": rc, "work": work, "doc": doc})
        _host_installs(fleet, work)
    return runs


def test_second_same_day_approval_is_not_aborted(approved_twice_same_day):
    # Arrange
    runs = approved_twice_same_day
    # Act
    rcs = [r["rc"] for r in runs]
    # Assert
    assert rcs == [0, 0]


def test_same_day_approvals_get_distinct_full_stamp_generations(
    approved_twice_same_day,
):
    # Arrange
    gens = [r["doc"]["generation"] for r in approved_twice_same_day]
    # Act
    shapes = [bool(_FULL_GEN.fullmatch(g)) for g in gens]
    # Assert
    assert (shapes, gens[0] != gens[1]) == ([True, True], True)


def test_host_rule_accepts_the_same_day_second_approval(
    approved_twice_same_day, tmp_path
):
    # Arrange
    first, second = (r["doc"] for r in approved_twice_same_day)
    # Act
    rc = _host_rule(tmp_path, first, second)
    # Assert
    assert rc == 0


def test_installer_history_dir_keeps_the_full_stamp_generation(
    approved_twice_same_day, tmp_path
):
    # Arrange
    first = approved_twice_same_day[0]["doc"]
    path = tmp_path / "installed.json"
    path.write_text(json.dumps(first))
    # Act
    out = subprocess.run(
        ["python3", "-I", "-c", _oldgen_snippet(), str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    # Assert
    assert out == first["generation"]
