"""The frozen copy of a reviewed script, on the real kernel."""

import os

import pytest

from scitex_security.secret._grant_script import _seal


@pytest.fixture
def frozen():
    fd = os.memfd_create("probe", os.MFD_ALLOW_SEALING)
    os.write(fd, b"reviewed")
    _seal(fd)
    yield fd
    os.close(fd)


@pytest.mark.parametrize(
    "change",
    [
        lambda fd: os.pwrite(fd, b"x", 0),
        lambda fd: os.pwrite(fd, b"x", 8),
        lambda fd: os.ftruncate(fd, 1),
    ],
    ids=["overwrite", "append", "shorten"],
)
def test_frozen_bytes_cannot_be_changed(frozen, change):
    # Arrange
    refused = pytest.raises(PermissionError)
    # Act
    # Assert
    with refused:
        change(frozen)


def test_frozen_bytes_stay_readable(frozen):
    # Arrange
    size = 100
    # Act
    data = os.pread(frozen, size, 0)
    # Assert
    assert data == b"reviewed"
