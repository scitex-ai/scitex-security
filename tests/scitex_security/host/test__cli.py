"""``scitex-security host check`` through the real click entry point."""

from __future__ import annotations

import json

import pytest
from _helpers import swap_attrs
from click.testing import CliRunner

from scitex_security.cli import main
from scitex_security.host import _cli

from ._recorded_host import OLD, RecordedHost


def _run(host, *args):
    with swap_attrs(_cli, check_host=host.check):
        return CliRunner().invoke(main, args)


def test_check_prints_the_summary_first_and_exits_with_the_verdict(tmp_path):
    # Arrange
    host = RecordedHost(tmp_path)
    host.runs(OLD)
    # Act
    result = _run(host, "host", "check")
    # Assert
    assert (result.exit_code, result.stdout.split(":")[0]) == (1, "Something to do")


@pytest.mark.parametrize(
    "args", [("host", "check", "--json"), ("--json", "host", "check")]
)
def test_check_json_holds_the_report(tmp_path, args):
    # Arrange
    host = RecordedHost(tmp_path)
    # Act
    result = _run(host, *args)
    # Assert
    assert json.loads(result.stdout)["status"] == "good"


def test_check_answers_on_the_machine_that_runs_the_tests():
    # Arrange
    args = ["host", "check", "--json"]
    # Act
    result = CliRunner().invoke(main, args)
    # Assert
    assert json.loads(result.stdout)["exit_code"] == result.exit_code
