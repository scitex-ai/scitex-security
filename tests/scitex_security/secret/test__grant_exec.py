"""scitex_security.secret._grant_exec: ``secret exec NAME -- CMD``.

The real CLI in a subprocess, as its own keeper with the built-in
``command`` approval channel (``_grant_channel_cmd.py`` plays the
operator's mailbox). Real gpg; dummy values only; no mocks.
"""

from __future__ import annotations

import subprocess
import sys
import time

import pytest
from _grant_fixtures import ge  # noqa: F401

VALUE = "dummy-token-value-7f3a"
REASON = "create the dummy repository"
#: A child that exits 7 when TOKEN_VAR holds the value, 9 otherwise.
CHECK = [
    sys.executable,
    "-c",
    f"import os,sys; sys.exit(7 if os.environ.get('TOKEN_VAR')=={VALUE!r} else 9)",
]


@pytest.fixture
def text_secret(ge):
    ge.put("tmp-text.gpg", (VALUE + "\n").encode())
    return ge


def _approve_open_request(env) -> None:
    (notice,) = env.asked()
    env.answer(notice, f"OK {env.code_in(notice)}")


def _granted(env):
    env.cli("request", "tmp-text", "--reason", REASON)
    _approve_open_request(env)
    return env


def _all(proc) -> bytes:
    return proc.stdout + proc.stderr


def test_with_an_approved_grant_the_command_gets_the_value_and_its_exit_code(
    text_secret,
):
    # Arrange
    env = _granted(text_secret)
    # Act
    proc = env.cli("exec", "tmp-text", "--env", "TOKEN_VAR", "--", *CHECK)
    # Assert
    assert (proc.returncode, VALUE.encode() in _all(proc), len(env.asked())) == (
        7,
        False,
        1,
    )


def test_an_existing_grant_is_reused_without_a_new_question(text_secret):
    # Arrange
    env = _granted(text_secret)
    env.cli("exec", "tmp-text", "--env", "TOKEN_VAR", "--", *CHECK)
    # Act
    proc = env.cli("exec", "tmp-text", "--env", "TOKEN_VAR", "--", *CHECK)
    # Assert
    assert (proc.returncode, len(env.asked())) == (7, 1)


def test_without_a_grant_it_asks_waits_for_the_answer_and_runs(text_secret):
    # Arrange
    env = text_secret
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "scitex_security",
            "secret",
            "exec",
            "tmp-text",
            "--env",
            "TOKEN_VAR",
            "--reason",
            REASON,
            "--interval",
            "2",
            "--",
            *CHECK,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env.env(env.keeper_home),
        cwd=str(env.root),
    )
    deadline = time.monotonic() + 60
    while not env.asked() and time.monotonic() < deadline:
        time.sleep(0.2)
    _approve_open_request(env)
    # Act
    out, errs = proc.communicate(timeout=120)
    # Assert
    assert (proc.returncode, b"approved" in errs, VALUE.encode() in out + errs) == (
        7,
        True,
        False,
    )


def test_without_a_grant_and_without_a_reason_it_says_what_to_add(text_secret):
    # Arrange
    env = text_secret
    # Act
    proc = env.cli("exec", "tmp-text", "--env", "TOKEN_VAR", "--", *CHECK)
    # Assert
    assert (proc.returncode, b"add --reason" in proc.stderr, env.asked()) == (
        2,
        True,
        [],
    )


def test_dry_run_asks_nothing_and_runs_nothing(text_secret):
    # Arrange
    env = text_secret
    # Act
    proc = env.cli(
        "exec",
        "tmp-text",
        "--env",
        "TOKEN_VAR",
        "--reason",
        REASON,
        "--dry-run",
        "--",
        *CHECK,
    )
    # Assert
    assert (proc.returncode, b"would ask" in proc.stderr, env.asked()) == (0, True, [])


def test_a_wrapper_script_is_named_loudly_and_its_exit_code_passes(text_secret):
    # Arrange
    env = _granted(text_secret)
    wrapper = env.root / "gh"
    wrapper.write_text("#!/bin/sh\nexit 3\n")
    wrapper.chmod(0o755)
    # Act
    proc = env.cli("exec", "tmp-text", "--env", "TOKEN_VAR", "--", str(wrapper))
    # Assert
    assert (
        proc.returncode,
        b"WARNING" in proc.stderr and str(wrapper).encode() in proc.stderr,
        b"--real-binary" in proc.stderr,
    ) == (3, True, True)


def test_real_binary_runs_the_given_program_instead(text_secret):
    # Arrange
    env = _granted(text_secret)
    wrapper = env.root / "gh"
    wrapper.write_text("#!/bin/sh\nexit 3\n")
    wrapper.chmod(0o755)
    # Act
    proc = env.cli(
        "exec",
        "tmp-text",
        "--env",
        "TOKEN_VAR",
        "--real-binary",
        sys.executable,
        "--",
        str(wrapper),
        *CHECK[1:],
    )
    # Assert
    assert proc.returncode == 7


def test_a_name_with_no_default_variable_needs_env(text_secret):
    # Arrange
    env = _granted(text_secret)
    # Act
    proc = env.cli("exec", "tmp-text", "--", *CHECK)
    # Assert
    assert (proc.returncode, b"--env VAR" in proc.stderr) == (2, True)


def test_github_names_fill_gh_token_and_github_token_by_default():
    # Arrange
    from scitex_security.secret._grant_exec import env_names

    # Act
    got = env_names("github-admin-20261222-to-20271222", ())
    # Assert
    assert got == ["GH_TOKEN", "GITHUB_TOKEN"]


def test_after_a_denial_it_exits_non_zero_and_says_the_grant_was_denied(text_secret):
    # Arrange
    env = text_secret
    env.cli("request", "tmp-text", "--reason", REASON)
    (notice,) = env.asked()
    env.answer(notice, "NO")
    # Act
    proc = env.cli(
        "exec", "tmp-text", "--env", "TOKEN_VAR", "--interval", "2", "--", *CHECK
    )
    # Assert
    assert (
        proc.returncode,
        b"is denied: denied by the operator" in proc.stderr,
        VALUE.encode() in _all(proc),
    ) == (2, True, False)
