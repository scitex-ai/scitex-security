#!/usr/bin/env python3
"""Back off from a keeper that cannot be reached through the relay.

Every host of a fleet may reach a remote keeper from one shared address (a
NAT). sshd on the keeper host throttles an address that keeps failing
(``PerSourcePenalties``, ``MaxStartups``), so one agent that retries in a
tight loop can lock every host of the fleet out of the keeper for a while.

Two limits, both on the client:

* within one call, a failure of the transport (the relay printed nothing
  and exited 255, as ssh does when it cannot connect) is retried at most :data:`ATTEMPTS` times in total, after
  exponential delays with full jitter (:func:`delay`);
* after a call has failed, every later call of the same Unix user waits out
  a cool-down that doubles with each consecutive failed call up to
  :data:`COOLDOWN_MAX_S`, and fails fast without connecting until then. The
  first answer from the keeper (an approval or a refusal alike) clears it.

A refusal by the keeper is an answer, never a transport failure: it is not
retried. The cool-down file holds only times and a count, no request.
"""

from __future__ import annotations

import json
import os
import random
import time
from pathlib import Path
from typing import Callable, Optional

from ._common import SecretError

#: Tries per call, the first included.
ATTEMPTS = 3
#: First retry delay (seconds) before jitter; doubles per retry.
BASE_DELAY_S = 2.0
#: Longest single retry delay (seconds).
MAX_DELAY_S = 30.0
#: Cool-down after the first failed call (seconds); doubles per failed call.
COOLDOWN_S = 30.0
#: Longest cool-down (seconds).
COOLDOWN_MAX_S = 15 * 60.0
#: Exit status of ssh itself when it cannot connect or log in.
SSH_TRANSPORT_EXIT = 255

STATE_FILENAME = "relay-backoff.json"


def delay(
    retry: int,
    base: float = BASE_DELAY_S,
    cap: float = MAX_DELAY_S,
    rng: Callable[[], float] = random.random,
) -> float:
    """Seconds to wait before retry number ``retry`` (1-based): uniform in
    ``[0, min(cap, base * 2**(retry - 1))]`` (full jitter, so hosts that
    failed together do not come back together)."""
    return rng() * min(cap, base * (2 ** max(retry - 1, 0)))


def is_transport_failure(returncode: int, first_line: bytes) -> bool:
    """True when the keeper did not answer: no answer line, and the exit
    status ssh uses for its own failures (refused, reset, throttled).

    A request may still have reached the keeper before the connection
    dropped; sending it again is safe, since the keeper refuses a second
    open request for the same name and agent."""
    return not first_line.strip() and returncode == SSH_TRANSPORT_EXIT


class Backoff:
    """The cool-down shared by every call of this Unix user.

    Parameters
    ----------
    path : Path or None
        The state file (``None``: no cool-down, retries only).
    cooldown, cooldown_max : float
        First and longest cool-down, in seconds.
    clock : callable
        Wall-clock seconds (the state is shared between processes).
    """

    def __init__(
        self,
        path: Optional[Path],
        cooldown: float = COOLDOWN_S,
        cooldown_max: float = COOLDOWN_MAX_S,
        clock: Callable[[], float] = time.time,
    ):
        self.path = path
        self.cooldown = cooldown
        self.cooldown_max = cooldown_max
        self.clock = clock

    def _load(self) -> dict:
        if self.path is None:
            return {}
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return state if isinstance(state, dict) else {}

    def _save(self, state: dict) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            os.replace(tmp, self.path)
        except OSError:
            # Cannot keep the cool-down: the per-call limit still applies.
            pass

    def check(self) -> None:
        """Raise without connecting while a cool-down is running."""
        state = self._load()
        until = float(state.get("until") or 0)
        left = until - self.clock()
        if left > 0:
            raise SecretError(
                "the keeper could not be reached recently; not trying again "
                f"for {int(left) + 1} s",
                [
                    "  all hosts may share one address: repeated tries can lock "
                    "every host out of the keeper",
                    f"  {int(state.get('failures') or 0)} failed call(s) in a row; "
                    "the first answer from the keeper clears this",
                ],
            )

    def failed(self) -> float:
        """Record a failed call; return the cool-down now running (s)."""
        state = self._load()
        failures = int(state.get("failures") or 0) + 1
        wait = min(self.cooldown_max, self.cooldown * (2 ** (failures - 1)))
        self._save({"failures": failures, "until": self.clock() + wait})
        return wait

    def succeeded(self) -> None:
        """The keeper answered: forget earlier failures."""
        if self._load():
            self._save({})


__all__ = [
    "ATTEMPTS",
    "Backoff",
    "STATE_FILENAME",
    "delay",
    "is_transport_failure",
]

# EOF
