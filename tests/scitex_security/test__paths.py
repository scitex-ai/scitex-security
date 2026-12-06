"""Tests for scitex_security._paths: the project-root walk.

Real filesystem and real cwd; no mocks. A directory the process cannot
search counts as no project, so state falls back to the user scope.
"""

import logging
import os

import pytest
from _helpers import unsearchable_cwd, working_dir

from scitex_security._paths import _project_root

needs_non_root = pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores directory permissions"
)


def test_project_root_finds_the_nearest_git_directory(tmp_path):
    # Arrange
    (tmp_path / ".git").mkdir()
    (tmp_path / "sub").mkdir()
    # Act
    with working_dir(tmp_path / "sub"):
        root = _project_root()
    # Assert
    assert root == tmp_path.resolve()


@needs_non_root
@pytest.mark.parametrize("locked", ["cwd", "parent"])
def test_unsearchable_cwd_counts_as_no_project(tmp_path, locked):
    # Arrange: what the walk finds from the searchable tmp_path (None
    # unless the temp dir itself sits inside a checkout)
    with working_dir(tmp_path):
        expected = _project_root()
    # Act
    with unsearchable_cwd(tmp_path, locked):
        root = _project_root()
    # Assert
    assert root == expected


@needs_non_root
def test_project_root_looks_past_an_unsearchable_directory(tmp_path):
    # Arrange
    (tmp_path / ".git").mkdir()
    # Act
    with unsearchable_cwd(tmp_path, "cwd"):
        root = _project_root()
    # Assert
    assert root == tmp_path.resolve()


def test_project_root_is_none_from_a_deleted_cwd(tmp_path):
    # Arrange
    gone = tmp_path / "gone"
    gone.mkdir()
    before = os.getcwd()
    os.chdir(gone)
    gone.rmdir()
    # Act
    try:
        root = _project_root()
    finally:
        os.chdir(before)
    # Assert
    assert root is None


@needs_non_root
def test_skipping_an_unsearchable_directory_is_logged(tmp_path, caplog):
    # Arrange
    caplog.set_level(logging.DEBUG, logger="scitex_security._config")
    # Act
    with unsearchable_cwd(tmp_path, "cwd") as work:
        _project_root()
    # Assert
    assert any(
        "skipping unreadable directory" in r.getMessage()
        and str(work) in r.getMessage()
        for r in caplog.records
    )
