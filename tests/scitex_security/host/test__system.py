"""scitex_security.host._system: files and programs, never mixed up."""

from __future__ import annotations

import os

import pytest
from _helpers import raised

from scitex_security.host._system import System

from ._recorded_host import RecordedHost


def test_recorded_tree_never_asks_the_machine_at_hand(tmp_path):
    # Arrange
    system = System(tmp_path)
    # Act
    done = system.run("sh", "-c", "exit 0")
    # Assert
    assert done is None


def test_program_from_the_named_folder_runs(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.program("probe", '#!/bin/sh\nprintf %s "$LC_ALL"\n')
    # Act
    done = host.system().run("probe")
    # Assert
    assert done.stdout == "C"


def test_absent_file_reads_as_none(tmp_path):
    # Arrange
    system = System(tmp_path)
    # Act
    text = system.read("/etc/nothing-here")
    # Assert
    assert text is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_unreadable_file_is_not_taken_for_an_absent_one(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write("/etc/closed").chmod(0)
    # Act
    error = raised(host.system().read, "/etc/closed")
    # Assert
    assert isinstance(error, PermissionError)
