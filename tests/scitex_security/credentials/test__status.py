"""credentials status: hashes only, local and from a remote probe's output."""

from __future__ import annotations

import hashlib
import json

from scitex_security.credentials import (
    local_status,
    parse_probe,
    remote_probe,
    rows_from,
)

NAME = "owner@example.org.gpg"


def test_rows_mark_a_matching_store_copy_ok(manifest_doc):
    # Arrange
    store = {NAME: "b" * 64}
    # Act
    (row,) = rows_from("h", manifest_doc, store, None, [NAME])
    # Assert
    assert row.store_state == "ok"


def test_rows_mark_a_different_store_copy_mismatch(manifest_doc):
    # Arrange
    store = {NAME: "f" * 64}
    # Act
    (row,) = rows_from("h", manifest_doc, store, None, [NAME])
    # Assert
    assert row.store_state == "MISMATCH"


def test_rows_mark_a_missing_store_copy(manifest_doc):
    # Arrange
    store = {NAME: None}
    # Act
    (row,) = rows_from("h", manifest_doc, store, None, [NAME])
    # Assert
    assert row.store_state == "missing"


def test_rows_compare_the_committed_copy(manifest_doc):
    # Arrange
    committed = {NAME: "f" * 64}
    # Act
    (row,) = rows_from("h", manifest_doc, {NAME: "b" * 64}, committed, [NAME])
    # Assert
    assert row.committed_state == "MISMATCH"


def test_local_status_reads_files_by_hash(fleet):
    # Arrange
    payload = fleet["store"] / "ref@example.org.gpg"
    # Act
    rows = local_status(str(fleet["trust"]), fleet["store"], ["ref@example.org.gpg"])
    # Assert
    assert (rows[0].store_state, rows[0].store) == (
        "ok",
        hashlib.sha256(payload.read_bytes()).hexdigest()[:16],
    )


def test_parse_probe_reads_manifest_and_sums(manifest_doc):
    # Arrange
    output = (
        json.dumps(manifest_doc)
        + "\n__SCITEX_STATUS_SPLIT__\n"
        + "b" * 64
        + "  /home/u/.pw/"
        + NAME
        + "\n"
    )
    # Act
    (row,) = parse_probe("remote", output, [NAME])
    # Assert
    assert (row.host, row.store_state) == ("remote", "ok")


def test_remote_probe_quotes_file_names():
    # Arrange
    names = ["a b@example.org.gpg"]
    # Act
    cmd = remote_probe("/etc/scitex-secrets", '"$HOME"/.pw', names)
    # Assert
    assert "'a b@example.org.gpg'" in cmd
