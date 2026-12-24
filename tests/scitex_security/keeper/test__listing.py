"""scitex_security.keeper._listing: the stored-secrets table."""

from __future__ import annotations

from ._keeper_fixtures import CONFIG, settings_from

from scitex_security.keeper._listing import format_table, stored_secrets


# ---------------------------------------------------------------------- list
def test_stored_secrets_sorted_with_lendable_marks(tmp_path):
    # Arrange
    for name, size in (("zz.gpg", 3), ("cf-dns.gpg", 10), ("cf-dns.policy.json", 1)):
        (tmp_path / name).write_bytes(b"x" * size)
    (tmp_path / ".retired").mkdir()
    (tmp_path / ".retired" / "old.gpg").write_bytes(b"x")
    settings = settings_from(CONFIG)
    # Act
    entries = stored_secrets(tmp_path, settings.requestable)
    # Assert
    assert [(e.name, e.size, e.lendable) for e in entries] == [
        ("cf-dns", 10, True),
        ("zz", 3, False),
    ]


def test_format_table_marks_lendable_in_both_languages(tmp_path):
    # Arrange
    (tmp_path / "cf-dns.gpg").write_bytes(b"x")
    (tmp_path / "zz.gpg").write_bytes(b"x")
    entries = stored_secrets(tmp_path, settings_from(CONFIG).requestable)
    # Act
    lines = format_table(entries)
    # Assert
    assert (
        lines[0].split(),
        lines[1].endswith("貸出可 (lendable)"),
        lines[2].endswith("不可 (not lendable)"),
    ) == (["NAME", "DATE", "SIZE", "LEND"], True, True)


def test_format_table_empty_store_says_how_to_add():
    # Arrange
    entries = []
    # Act
    lines = format_table(entries)
    # Assert
    assert "scitex-security keeper add NAME" in lines[0]


# EOF
