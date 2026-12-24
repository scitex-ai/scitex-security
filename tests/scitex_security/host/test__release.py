"""scitex_security.host._release: the release and the end of its support."""

from __future__ import annotations

from datetime import date, timedelta

import pytest

from scitex_security.host._release import check_support, read_os_release, support_end

from ._recorded_host import DEBIAN, RecordedHost, levels


@pytest.mark.parametrize(
    ("days_left", "level"), [(-1, "todo"), (30, "note"), (400, "ok")]
)
def test_support_end_is_judged_by_the_days_left(tmp_path, days_left, level):
    # Arrange
    host = RecordedHost(tmp_path)
    host.support_until(str(date.today() + timedelta(days=days_left)))
    system = host.system()
    # Act
    _, findings = check_support(system, read_os_release(system))
    # Assert
    assert levels(findings, "support") == [level]


def test_debian_support_ends_with_its_long_term_support(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.write("/etc/os-release", DEBIAN)
    host.write(
        "/usr/share/distro-info/debian.csv",
        "version,codename,series,created,release,eol,eol-lts\n"
        "12,Bookworm,bookworm,2021-08-14,2023-06-10,2090-06-10,2092-06-30\n",
    )
    system = host.system()
    # Act
    end = support_end(system, read_os_release(system))
    # Assert
    assert end == date(2092, 6, 30)


def test_missing_table_is_told_as_not_known(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    (host.root / "usr/share/distro-info/ubuntu.csv").unlink()
    system = host.system()
    # Act
    end, findings = check_support(system, read_os_release(system))
    # Assert
    assert (end, "not known here" in findings[0].text) == (None, True)
