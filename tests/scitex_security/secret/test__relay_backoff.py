"""scitex_security.secret._relay_backoff: a client that cannot reach the
keeper backs off instead of hammering the keeper host's sshd.

The relay programs here are real executables run by ``call_relay`` (no
mocks): one fails like ssh does when it cannot connect (no output, exit
255), one answers like a keeper. Each run is counted in a file, so the
tests see how often the client really connected.
"""

from __future__ import annotations

import json
import stat
import sys
import textwrap
from pathlib import Path

from scitex_security.secret._common import SecretError
from scitex_security.secret._grant_client import call_relay
from scitex_security.secret._relay_backoff import Backoff, delay

ANSWER = {"ok": True, "grants": [], "client": "host-a"}
REFUSAL = {"ok": False, "error": "no restricted secret named 'tmp-x.gpg'"}


def _relay(tmp_path: Path, *, fail_first: int, answer: dict) -> tuple:
    """A relay program that fails ``fail_first`` times (exit 255, no
    output), then prints ``answer``. Returns (argv, counter file)."""
    counter = tmp_path / "runs"
    script = tmp_path / "relay.py"
    script.write_text(
        textwrap.dedent(
            f"""
            import sys
            from pathlib import Path
            sys.stdin.read()
            counter = Path({str(counter)!r})
            runs = int(counter.read_text()) + 1 if counter.exists() else 1
            counter.write_text(str(runs))
            if runs <= {fail_first}:
                sys.exit(255)
            print({json.dumps(answer)!r})
            sys.exit(0 if {answer.get("ok")!r} else 1)
            """
        )
    )
    return [sys.executable, str(script)], counter


def _runs(counter: Path) -> int:
    return int(counter.read_text()) if counter.exists() else 0


def _fails(argv, state: Path, attempts: int) -> str:
    """Run one call that must fail; return its message ('' if it did not)."""
    try:
        call_relay(
            argv,
            {"op": "status"},
            backoff_file=state,
            attempts=attempts,
            base_delay=0.01,
        )
    except SecretError as exc:
        return exc.message
    return ""


def test_a_transport_failure_is_retried_a_capped_number_of_times(tmp_path):
    # Arrange
    argv, counter = _relay(tmp_path, fail_first=99, answer=ANSWER)
    state = tmp_path / "state" / "relay-backoff.json"
    # Act
    message = _fails(argv, state, 3)
    # Assert
    assert (
        _runs(counter),
        "after 3 tries" in message,
        stat.S_IMODE(state.stat().st_mode),
        json.loads(state.read_text())["failures"],
    ) == (3, True, 0o600, 1)


def test_after_a_failed_call_later_calls_wait_without_connecting(tmp_path):
    # Arrange
    argv, counter = _relay(tmp_path, fail_first=99, answer=ANSWER)
    state = tmp_path / "relay-backoff.json"
    first = _fails(argv, state, 2)
    # Act
    second = _fails(argv, state, 2)
    # Assert
    assert (_runs(counter), bool(first), "not trying again" in second) == (
        2,
        True,
        True,
    )


def test_a_transient_failure_then_an_answer_succeeds_and_clears_the_cool_down(tmp_path):
    # Arrange
    argv, counter = _relay(tmp_path, fail_first=1, answer=ANSWER)
    state = tmp_path / "relay-backoff.json"
    state.write_text(json.dumps({"failures": 2, "until": 0}))
    # Act
    got = call_relay(
        argv, {"op": "status"}, backoff_file=state, attempts=3, base_delay=0.01
    )
    # Assert
    assert (got, _runs(counter), json.loads(state.read_text())) == (ANSWER, 2, {})


def test_a_refusal_by_the_keeper_is_an_answer_and_is_not_retried(tmp_path):
    # Arrange
    argv, counter = _relay(tmp_path, fail_first=0, answer=REFUSAL)
    state = tmp_path / "relay-backoff.json"
    # Act
    message = _fails(argv, state, 3)
    # Assert
    assert (_runs(counter), message, state.exists()) == (
        1,
        REFUSAL["error"],
        False,
    )


def test_the_retry_delay_grows_exponentially_with_full_jitter_and_a_cap():
    # Arrange
    top = [delay(n, base=2.0, cap=30.0, rng=lambda: 1.0) for n in (1, 2, 3, 4, 5)]
    # Act
    bottom = delay(3, base=2.0, cap=30.0, rng=lambda: 0.0)
    # Assert
    assert (top, bottom) == ([2.0, 4.0, 8.0, 16.0, 30.0], 0.0)


def test_the_cool_down_doubles_per_failed_call_up_to_its_cap(tmp_path):
    # Arrange
    backoff = Backoff(
        tmp_path / "relay-backoff.json",
        cooldown=10,
        cooldown_max=25,
        clock=lambda: 1000.0,
    )
    # Act
    waits = [backoff.failed() for _ in range(4)]
    # Assert
    assert (waits, json.loads(backoff.path.read_text())) == (
        [10, 20, 25, 25],
        {"failures": 4, "until": 1025.0},
    )


def test_an_unreadable_state_file_does_not_block_a_call(tmp_path):
    # Arrange
    argv, counter = _relay(tmp_path, fail_first=0, answer=ANSWER)
    state = tmp_path / "relay-backoff.json"
    state.write_text("not json")
    # Act
    got = call_relay(argv, {"op": "status"}, backoff_file=state, attempts=1)
    # Assert
    assert (got, _runs(counter)) == (ANSWER, 1)


# EOF
