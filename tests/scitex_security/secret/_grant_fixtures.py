"""Shared fixtures for the grant tests: REAL gpg, a keeper keyring that is
separate from the agent's, temp state, and a fake approval channel.

Hermetic like ``_secret_fixtures``: every test gets its own HOME, TMPDIR,
state directory, restricted store and keyrings under ``tmp_path``; nothing
of the real user is read or written. Every secret is a dummy value.

Two fakes stand in for the operator's mail, both through the public
channel interface (no internals are replaced):

* :class:`FakeChannel` -- an object passed to ``GrantEngine(channel=...)``;
* ``_grant_channel_cmd.py`` -- a program for the built-in ``command``
  channel, used where the real CLI runs in a subprocess.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from _secret_fixtures import CLEAN_ENV_DROP, SRC, _gpg, _new_key

from scitex_security.secret._grant_channel import Ask, ChannelError, Reply
from scitex_security.secret._grant_engine import GrantEngine
from scitex_security.secret._grant_factor import TotpStore, totp
from scitex_security.secret._grant_model import Caller, GrantSettings, show_code

CHANNEL_CMD = Path(__file__).with_name("_grant_channel_cmd.py")
SECRET = b"dummy-restricted-value\x00\xff\n"
DROP = CLEAN_ENV_DROP + (
    "SCITEX_DIR",
    "SCITEX_SECURITY_HOME",
    "SCITEX_SECURITY_AGENT_ID",
    "SCITEX_CARDS_AGENT_ID",
    "SCITEX_SECURITY_GRANTS_DIR",
    "SCITEX_SECURITY_GRANTS_SOCKET",
    "SCITEX_SECURITY_GRANTS_RELAY",
    "SCITEX_SECURITY_RESTRICTED_STORE",
    "SCITEX_SECURITY_RESTRICTED_RECIPIENTS",
)


class FakeClock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeChannel:
    """Records what was asked; replies are whatever the test delivers."""

    def __init__(self, fail: bool = False):
        self.asked: list = []
        self.inbox: list = []
        self.alerts: list = []
        self.fail = fail
        self._n = 0

    def alert(self, text: str) -> None:
        self.alerts.append(text)

    def ask(self, ask: Ask) -> None:
        if self.fail:
            raise ChannelError("dummy channel is down")
        self.asked.append(ask)

    def replies(self, since: float) -> list:
        return list(self.inbox)

    def deliver(self, event_id: str, text: str, verified: bool = True) -> Reply:
        self._n += 1
        reply = Reply(event_id, f"reply-{self._n}", verified, text)
        self.inbox.append(reply)
        return reply

    def approve(self, ask: Ask) -> Reply:
        return self.deliver(ask.event_id, f"OK {show_code(ask.code)}")


def make_channel(options: dict) -> FakeChannel:
    """Factory for ``load_channel("_grant_fixtures:make_channel")``."""
    return FakeChannel(fail=bool(options.get("fail")))


def not_a_channel(options: dict) -> object:
    return object()


def _kill(home: Path) -> None:
    subprocess.run(
        ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
        capture_output=True,
        check=False,
    )


class GrantEnv:
    """Keeper + agent keyrings, a restricted store, and the real CLI."""

    def __init__(self, root: Path):
        self.root = root
        self.home = root / "home"
        self.keeper_home = root / "kk"
        self.agent_home = root / "ak"
        self.state = root / "state"
        self.store = root / "rstore"
        self.recipients = root / "rkeys"
        self.tmpdir = root / "tmp"
        self.mail = root / "mail"
        for d in (self.home, self.tmpdir, self.mail, self.recipients / "keeper"):
            d.mkdir(parents=True)
        for d in (self.keeper_home, self.agent_home):
            d.mkdir(mode=0o700)
        keeper, _ = _new_key(self.keeper_home, "Dummy Keeper <keeper@example.invalid>")
        self.agent_fpr, _ = _new_key(
            self.agent_home, "Dummy Agent <agent@example.invalid>"
        )
        (self.recipients / "keeper" / "fingerprint").write_text(keeper + "\n")
        (self.recipients / "keeper" / "public.asc").write_text(
            _gpg(self.keeper_home, "--armor", "--export", keeper)
        )
        self.config = root / "config.yaml"
        self.write_config()
        self.settings = GrantSettings(
            dir=self.state,
            store=self.store,
            recipients=self.recipients,
            allow=("tmp-*", "dns-admin"),
            deny=("tmp-forbidden*",),
            poll_interval_s=0,
            factors=("code",),
            # The defaults are one open question, one read; most tests here
            # are about something else and say so when they are not.
            max_pending=3,
            max_pending_per_client=3,
            max_reads=0,
        )

    # config / env ---------------------------------------------------------
    def write_config(self, **extra) -> None:
        section = {
            "allow": ["tmp-*", "dns-admin"],
            "deny": ["tmp-forbidden*"],
            "poll_interval": 0,
            "factors": ["code"],
            "max_pending": 3,
            "max_pending_per_client": 3,
            "max_reads": 0,
            "channel": "command",
            "channel_options": {
                "trust_command_verified": True,
                "ask": [
                    sys.executable,
                    str(CHANNEL_CMD),
                    "ask",
                    str(self.mail),
                    "{event_id}",
                    "{notice_file}",
                ],
                "replies": [
                    sys.executable,
                    str(CHANNEL_CMD),
                    "replies",
                    str(self.mail),
                ],
            },
        }
        section.update(extra)
        self.config.write_text(json.dumps({"secret_grants": section}))

    def env(self, gnupghome: Path, agent: str = "agent-a", socket=None) -> dict:
        env = {k: v for k, v in os.environ.items() if k not in DROP}
        env.update(
            HOME=str(self.home),
            GNUPGHOME=str(gnupghome),
            TMPDIR=str(self.tmpdir),
            SCITEX_SECURITY_CONFIG=str(self.config),
            SCITEX_SECURITY_GRANTS_DIR=str(self.state),
            SCITEX_SECURITY_RESTRICTED_STORE=str(self.store),
            SCITEX_SECURITY_RESTRICTED_RECIPIENTS=str(self.recipients),
            SCITEX_SECURITY_AGENT_ID=agent,
            PYTHONPATH=os.pathsep.join(
                [str(SRC)] + [p for p in [env.get("PYTHONPATH")] if p]
            ),
            LANG="C.UTF-8",
        )
        if socket is not None:
            env["SCITEX_SECURITY_GRANTS_SOCKET"] = str(socket)
        return env

    def cli(self, *args, env=None, data: bytes = b"") -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "scitex_security", "secret", *args],
            input=data,
            capture_output=True,
            env=env if env is not None else self.env(self.keeper_home),
            cwd=str(self.root),
            timeout=120,
        )

    # in-process helpers ---------------------------------------------------
    def engine(self, channel=None, clock=None, **changes) -> GrantEngine:
        settings = replace(self.settings, **changes) if changes else self.settings
        return GrantEngine(settings, channel, clock or FakeClock())

    def put(self, name: str = "tmp-token.gpg", value: bytes = SECRET) -> Path:
        """Store a restricted secret as the keeper would hold it."""
        from scitex_security.secret import encrypt

        return encrypt(
            name, value, store=self.store, recipient_dir=self.recipients
        ).path

    # the operator, for the command channel --------------------------------
    def asked(self) -> list:
        return sorted((self.mail / "asked").glob("*.json"))

    def code_in(self, notice: Path) -> str:
        text = json.dumps(json.loads(notice.read_text()))
        return re.search(r"OK ([A-Z0-9]{4}-[A-Z0-9]{4})", text).group(1)

    def answer(self, notice: Path, text: str, verified: bool = True) -> None:
        row = {
            "event_id": notice.stem,
            "reply_id": f"r-{time.monotonic_ns()}",
            "verified": verified,
            "text": text,
        }
        with open(self.mail / "replies.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")


CALLER = Caller("agent-a", os.getuid(), os.getpid(), "dummy-host")
OTHER_AGENT = Caller("agent-b", os.getuid(), os.getpid(), "dummy-host")
OTHER_UID = Caller("agent-a", os.getuid() + 1, 1, "dummy-host")
#: The same agent name, asked through two different relay clients.
HOST_A = Caller("agent-a", os.getuid(), os.getpid(), "host-a", client="host-a")
HOST_B = Caller("agent-a", os.getuid(), os.getpid(), "host-b", client="host-b")


@pytest.fixture
def ge(tmp_path):
    """A hermetic grant environment; this process holds the KEEPER keyring."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed in this environment")
    root = tmp_path / "g"
    root.mkdir()
    env = GrantEnv(root)
    saved = {k: os.environ.get(k) for k in DROP + ("HOME", "TMPDIR")}
    for k in DROP:
        os.environ.pop(k, None)
    os.environ.update(
        HOME=str(env.home), GNUPGHOME=str(env.keeper_home), TMPDIR=str(env.tmpdir)
    )
    try:
        yield env
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        _kill(env.keeper_home)
        _kill(env.agent_home)


@pytest.fixture
def stored(ge):
    ge.put("tmp-token.gpg")
    return ge


@pytest.fixture
def approved(stored):
    """(env, engine, channel, clock, grant) with one approved 30m grant."""
    channel, clock = FakeChannel(), FakeClock()
    engine = stored.engine(channel, clock)
    grant = engine.request("tmp-token", "rotate the dummy record", "30m", CALLER)
    channel.approve(channel.asked[0])
    engine.poll(force=True)
    return stored, engine, channel, clock, grant


@pytest.fixture
def approved_but_keyless(approved):
    """``approved``, with this process moved to the AGENT keyring, which has
    no restricted key (``ge`` restores the environment on teardown)."""
    os.environ["GNUPGHOME"] = str(approved[0].agent_home)
    return approved


#: The shared secret of the RFC 6238 test vectors (SHA-1).
RFC_KEY = b"12345678901234567890"


def enroll(env, clock, key: bytes = RFC_KEY) -> TotpStore:
    """Enrol and confirm an authenticator, then move to the next time step
    (a step is accepted once, and confirming used the current one)."""
    store = TotpStore(env.state)
    store.enroll(secret=key)
    store.confirm(totp(key, clock.now), clock.now)
    clock.advance(30)
    return store


def app_code(clock, key: bytes = RFC_KEY) -> str:
    """What the operator's authenticator app shows now."""
    return totp(key, clock.now)


@pytest.fixture
def two_factor(stored):
    """(env, engine, channel, clock): code + authenticator, enrolled."""
    channel, clock = FakeChannel(), FakeClock()
    enroll(stored, clock)
    engine = stored.engine(channel, clock, factors=("code", "totp"))
    return stored, engine, channel, clock


def events(engine) -> list:
    return [r["event"] for r in engine.state.read_audit()]


def refusal(call, *args, **kwargs):
    """The SecretError ``call`` raises, or None when it does not refuse."""
    from scitex_security.secret import SecretError

    try:
        call(*args, **kwargs)
    except SecretError as exc:
        return exc
    return None


def refusal_text(call, *args, **kwargs) -> str:
    exc = refusal(call, *args, **kwargs)
    return "" if exc is None else exc.message
