"""The ``credentials add`` command line, run as a process: pipe refused, terminal accepted."""

from __future__ import annotations

import json
import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from _stub_hosts import NAME, StubFleet, sha
from conftest import encrypt

import scitex_security
from scitex_security.credentials._cli import credentials_group

#: Runs the real command. ``_common.run`` starts sudo and gpg with a fixed
#: PATH; the short sudo program of this test is put in front of it.
DRIVER = """
import sys
from scitex_security._rotate import _common
from scitex_security.cli import main
fixed = _common.safe_env
_common.safe_env = lambda home: dict(fixed(home), PATH=sys.argv[1] + ":/usr/bin:/bin")
main(sys.argv[2:])
"""


@pytest.fixture
def command(tmp_path, keys):
    """``(fleet, argv, env)`` of one complete ``credentials add``."""
    fleet = StubFleet(tmp_path, keys)
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump({"rotate_credential": fleet.section}))
    cipher = encrypt(keys, "host", b"new-value\n")
    (tmp_path / NAME).write_bytes(cipher)
    argv = [sys.executable, "-c", DRIVER, str(fleet.bin)]
    argv += ["credentials", "add", NAME, "--ciphertext", str(tmp_path / NAME)]
    argv += ["--sha256", sha(cipher), "--config", str(config)]
    env = {k: v for k, v in fleet.env.items() if v is not None}
    env["PYTHONPATH"] = str(Path(scitex_security.__file__).resolve().parent.parent)
    env["GNUPGHOME"] = str(keys["base"] / "host")
    return fleet, argv, env


def _with_pipe(command, tmp_path):
    fleet, argv, env = command
    proc = subprocess.run(
        argv,
        input="install\ninstall\n",
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        start_new_session=True,
        timeout=60,
    )
    return fleet, proc


def test_a_piped_word_is_refused(command, tmp_path):
    # Arrange
    reason = "no controlling terminal"
    # Act
    _, proc = _with_pipe(command, tmp_path)
    # Assert
    assert (proc.returncode, reason in proc.stderr) == (2, True)


def test_a_piped_word_signs_and_installs_nothing(command, tmp_path):
    # Arrange
    base = command[0].base
    # Act
    fleet, _ = _with_pipe(command, tmp_path)
    # Assert
    assert (fleet.pair("ctl"), fleet.bundles()) == (base, [])


def test_a_piped_word_is_not_logged_as_typed(command, tmp_path):
    # Arrange
    unwanted = "typed"
    # Act
    fleet, _ = _with_pipe(command, tmp_path)
    # Assert
    assert [d.get("confirmed_by") for d in fleet.decisions()] == [None], unwanted


def _on_terminal(argv, env, cwd, word, ahead=b""):
    """Run ``argv`` on a new terminal; type ``ahead`` at once and ``word`` after the prompt."""
    pid, fd = pty.fork()
    if pid == 0:  # child
        os.chdir(cwd)
        os.execve(argv[0], argv, env)
    os.write(fd, ahead)
    seen, typed, deadline = b"", False, time.monotonic() + 60
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:  # the child closed the terminal
            break
        if not chunk:
            break
        seen += chunk
        if not typed and b"Type 'install'" in seen:
            os.write(fd, word + b"\n")
            typed = True
    os.close(fd)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), seen.decode()


@pytest.mark.parametrize("word,status", [(b"install", 0), (b"yes", 2)])
def test_the_word_typed_on_a_terminal_decides(command, tmp_path, word, status):
    # Arrange
    fleet, argv, env = command
    # Act
    code, _ = _on_terminal(argv, env, tmp_path, word)
    # Assert
    assert (code, NAME in fleet.names("worker")) == (status, status == 0)


def test_only_a_line_typed_after_the_prompt_counts(command, tmp_path):
    # Arrange
    fleet, argv, env = command
    # Act
    code, _ = _on_terminal(argv, env, tmp_path, b"no", ahead=b"install\n")
    # Assert
    assert (code, fleet.pairs()) == (2, (fleet.base, fleet.base))


def test_the_typed_word_is_logged_as_typed(command, tmp_path):
    # Arrange
    fleet, argv, env = command
    # Act
    _on_terminal(argv, env, tmp_path, b"install")
    # Assert
    assert json.dumps(fleet.decisions()[0]).count('"confirmed_by": "typed"') == 1


def test_install_bundle_and_add_are_registered():
    # Arrange
    wanted = {"add", "install-bundle"}
    # Act
    names = set(credentials_group.commands)
    # Assert
    assert wanted <= names


def test_every_other_add_command_still_offers_dry_run_and_yes():
    # Arrange -- the audit exemption is by leaf name, so check the others here
    from scitex_security.cli import main

    def leaves(group, path=()):
        for name, cmd in group.commands.items():
            if hasattr(cmd, "commands"):
                yield from leaves(cmd, (*path, name))
            else:
                yield (*path, name), {o for p in cmd.params for o in p.opts}

    # Act
    missing = [
        path
        for path, flags in leaves(main)
        if path[-1].split("-")[0] == "add"
        and path != ("credentials", "add")
        and not {"--dry-run", "--yes"} <= flags
    ]
    # Assert
    assert missing == []
