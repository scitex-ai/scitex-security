"""scitex_security.secret._use_ssh / _grant_use: SSH certificates per grant.

The CA's private key is a restricted secret held by the REAL keeper engine
(real gpg); a REAL unprivileged sshd trusts only that CA and only listed
principals (``_use_sshd``). The agent gets a certificate for a throwaway
key, never the CA key, and the certificate is bounded by the policy and
the grant: tried here by logging in for real. No mocks; dummy keys only.
"""

from __future__ import annotations

import base64
import datetime as dt
import os
import re
import signal
import subprocess
import sys
import time

import pytest
from _grant_fixtures import CALLER, HOST_A, HOST_B, events, ge, refusal  # noqa: F401
from _secret_fixtures import SRC
from _use_fixtures import approve, keeper_engine, op, store
from _use_sshd import ME, new_key, start_sshd  # noqa: F401

from scitex_security.secret._grant_ops import dispatch

NAME = "tmp-ca"
PRINCIPAL = f"{ME}@target"


def _policy(**changes) -> dict:
    section = {"principals": [PRINCIPAL], "validity": "5m"}
    section.update(changes)
    return {"ssh_cert": section}


@pytest.fixture
def ca(ge):
    """(engine, channel, clock, ca_private, ca_public): a CA key stored as a
    use-only secret with the default policy, no grant yet."""
    engine, channel, clock = keeper_engine(ge)
    key = new_key(ge.root / "ca", "dummy-ca")
    private = key.read_bytes()
    stored = store(ge, engine, NAME, private, _policy())
    key.unlink()
    return engine, channel, clock, private, stored["ca_public_key"]


def _restore(ge, engine, private: bytes, **changes) -> None:
    store(ge, engine, NAME, private, _policy(**changes))


def _throwaway(ge, stem: str = "agent-key"):
    key = new_key(ge.root / stem, "throwaway")
    return key, (ge.root / f"{stem}.pub").read_text()


def _certify(engine, public, caller=CALLER, **extra) -> dict:
    return op(engine, NAME, "ssh.certify", caller, public_key=public, **extra)


def _login(ge, sshd, key, certificate: str) -> subprocess.CompletedProcess:
    cert = ge.root / f"{key.name}-cert.pub"
    cert.write_text(certificate + "\n")
    return subprocess.run(
        [
            "ssh",
            "-i",
            str(key),
            "-o",
            f"CertificateFile={cert}",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            *sshd.args("echo", "LOGIN-OK"),
        ],
        capture_output=True,
        timeout=60,
    )


def _inspect(certificate: str, ge) -> str:
    path = ge.root / "inspect-cert.pub"
    path.write_text(certificate + "\n")
    return subprocess.run(
        ["ssh-keygen", "-L", "-f", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout


def _code(call, *args, **kwargs):
    exc = refusal(call, *args, **kwargs)
    return None if exc is None else exc.code


# ------------------------------------------------------------ the happy path
def test_an_approved_grant_gives_a_certificate_that_logs_in(ge, ca, start_sshd):
    # Arrange
    engine, channel, _, _, ca_public = ca
    sshd = start_sshd(ca_public, [PRINCIPAL])
    grant = approve(engine, channel, NAME)
    key, public = _throwaway(ge)
    # Act
    answer = _certify(engine, public)
    login = _login(ge, sshd, key, answer["certificate"])
    # Assert
    shown = _inspect(answer["certificate"], ge)
    assert (
        login.returncode,
        login.stdout.strip(),
        answer["principals"],
        grant.id in shown,
        "Extensions: (none)" in shown
        or re.search(r"Extensions:\s*\n\s*$", shown) is not None,
        events(engine)[-1],
    ) == (0, b"LOGIN-OK", [PRINCIPAL], True, True, "used")


def test_the_answer_never_contains_the_ca_private_key(ge, ca):
    # Arrange
    engine, channel, _, private, _ = ca
    approve(engine, channel, NAME)
    _, public = _throwaway(ge)
    # Act
    answer = _certify(engine, public)
    # Assert
    text = repr(answer)
    body = b"".join(private.splitlines()[1:-1])
    assert ("PRIVATE KEY" in text, body[:40].decode() in text) == (False, False)


def test_the_ca_key_is_never_released_either(ge, ca):
    # Arrange
    engine, channel, *_ = ca
    approve(engine, channel, NAME)
    # Act
    exc = refusal(engine.read, NAME, CALLER)
    # Assert
    assert "use-only" in exc.message


# --------------------------------------------------------- destination
def test_a_principal_the_target_does_not_list_is_refused_by_sshd(ge, ca, start_sshd):
    # Arrange: the CA is trusted, but the target lists another principal
    engine, channel, _, _, ca_public = ca
    sshd = start_sshd(ca_public, [f"{ME}@another-target"])
    approve(engine, channel, NAME)
    key, public = _throwaway(ge)
    # Act
    login = _login(ge, sshd, key, _certify(engine, public)["certificate"])
    # Assert
    assert (login.returncode, b"LOGIN-OK" in login.stdout) == (255, False)


def test_the_agent_cannot_choose_principals_validity_or_extensions(ge, ca):
    # Arrange
    engine, channel, *_ = ca
    approve(engine, channel, NAME)
    _, public = _throwaway(ge)
    # Act
    answer = _certify(
        engine,
        public,
        principals=["root@target"],
        validity="1h",
        extensions=["permit-port-forwarding"],
    )
    # Assert
    shown = _inspect(answer["certificate"], ge)
    assert (
        "root@target" in shown,
        "permit-port-forwarding" in shown,
        PRINCIPAL in shown,
    ) == (False, False, True)


def test_a_source_address_restriction_is_enforced_by_sshd(ge, ca, start_sshd):
    # Arrange
    engine, channel, _, private, ca_public = ca
    _restore(ge, engine, private, source_addresses=["192.0.2.7/32"])
    sshd = start_sshd(ca_public, [PRINCIPAL])
    approve(engine, channel, NAME)
    key, public = _throwaway(ge)
    # Act
    login = _login(ge, sshd, key, _certify(engine, public)["certificate"])
    # Assert
    assert (login.returncode, b"LOGIN-OK" in login.stdout) == (255, False)


# -------------------------------------------------------------- time
def test_an_expired_certificate_is_refused_by_sshd_itself(ge, ca, start_sshd):
    # Arrange
    engine, channel, _, private, ca_public = ca
    _restore(ge, engine, private, validity="10s")
    sshd = start_sshd(ca_public, [PRINCIPAL])
    approve(engine, channel, NAME)
    key, public = _throwaway(ge)
    certificate = _certify(engine, public)["certificate"]
    # Act
    fresh = _login(ge, sshd, key, certificate)
    time.sleep(11)
    stale = _login(ge, sshd, key, certificate)
    # Assert
    assert (fresh.returncode, stale.returncode) == (0, 255)


def test_a_certificate_never_outlives_the_grant(ge, ca):
    # Arrange: policy 5m, grant 90s
    engine, channel, *_ = ca
    approve(engine, channel, NAME, ttl="90s")
    _, public = _throwaway(ge)
    # Act
    shown = _inspect(_certify(engine, public)["certificate"], ge)
    # Assert: valid from 60 s ago (clock skew) to 90 s ahead
    found = re.search(r"Valid: from (\S+) to (\S+)", shown)

    span = dt.datetime.fromisoformat(found.group(2)) - dt.datetime.fromisoformat(
        found.group(1)
    )
    assert span.total_seconds() == 150


def test_no_certificate_without_a_grant_or_after_it_ends(ge, ca):
    # Arrange
    engine, channel, clock, *_ = ca
    _, public = _throwaway(ge)
    # Act
    before = _code(_certify, engine, public)
    approve(engine, channel, NAME, ttl="10m")
    clock.advance(11 * 60)
    after = _code(_certify, engine, public)
    # Assert
    assert (before, after) == (3, 3)


def test_another_relay_client_cannot_get_a_certificate_on_my_grant(ge, ca):
    # Arrange
    engine, channel, *_ = ca
    approve(engine, channel, NAME, caller=HOST_A)
    _, public = _throwaway(ge)
    # Act
    theirs = _code(_certify, engine, public, caller=HOST_B)
    # Assert
    assert theirs == 3


# ------------------------------------------------------------ input
@pytest.mark.parametrize(
    "bad",
    [
        "not a key",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
        "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ= x",
        "ssh-ed25519 AAAA\nssh-ed25519 AAAA",
        "ssh-dss AAAAB3NzaC1kc3M=",
    ],
)
def test_anything_but_one_plain_public_key_is_refused(ge, ca, bad):
    # Arrange
    engine, channel, *_ = ca
    approve(engine, channel, NAME)
    # Act
    code = _code(_certify, engine, bad)
    # Assert
    assert code == 2


def test_the_cas_own_public_key_is_not_signed(ge, ca):
    # Arrange
    engine, channel, _, _, ca_public = ca
    approve(engine, channel, NAME)
    # Act
    exc = refusal(_certify, engine, ca_public)
    # Assert
    assert "CA's own key" in exc.message


def test_a_value_that_is_not_an_ssh_key_is_refused_when_stored(ge):
    # Arrange
    engine, *_ = keeper_engine(ge)
    # Act
    exc = refusal(store, ge, engine, NAME, b"not-an-ssh-private-key", _policy())
    # Assert
    assert "not a usable OpenSSH private key" in exc.message


# ------------------------------------------------ command, revocation
def test_a_forced_command_is_all_a_certificate_can_run(ge, ca, start_sshd):
    # Arrange
    engine, channel, _, private, ca_public = ca
    _restore(ge, engine, private, force_command="echo FORCED-ONLY")
    sshd = start_sshd(ca_public, [PRINCIPAL])
    approve(engine, channel, NAME)
    key, public = _throwaway(ge)
    cert = ge.root / "forced-cert.pub"
    cert.write_text(_certify(engine, public)["certificate"] + "\n")
    # Act
    login = subprocess.run(
        ["ssh", "-i", str(key), "-o", f"CertificateFile={cert}",
         "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
         *sshd.args("echo", "ARBITRARY-CMD")],
        capture_output=True, timeout=60,
    )  # fmt: skip
    # Assert
    assert login.stdout.split() == [b"FORCED-ONLY"]


def test_the_revocation_list_stops_a_certificate_issued_before_a_revoke(
    ge, ca, start_sshd
):
    # Arrange
    engine, channel, _, _, ca_public = ca
    sshd = start_sshd(ca_public, [PRINCIPAL], krl=True)
    approve(engine, channel, NAME)
    key, public = _throwaway(ge)
    certificate = _certify(engine, public)["certificate"]
    engine.revoke(NAME, CALLER)
    answer = dispatch(engine, "ssh.krl", {"name": NAME}, CALLER, admin=True)
    sshd.krl.write_bytes(base64.b64decode(answer["krl_b64"]))
    # Act
    login = _login(ge, sshd, key, certificate)
    # Assert
    assert (len(answer["serials"]), login.returncode) == (1, 255)


def test_only_the_operator_can_fetch_the_revocation_list(ge, ca):
    # Arrange
    engine, *_ = ca
    # Act
    exc = refusal(dispatch, engine, "ssh.krl", {"name": NAME}, CALLER, admin=False)
    # Assert
    assert "for the operator" in exc.message


@pytest.mark.parametrize("kind", ["rsa1024", "mislabelled"])
def test_weak_or_mislabelled_keys_are_refused(ge, ca, kind):
    # Arrange
    engine, channel, *_ = ca
    approve(engine, channel, NAME)
    rsa = ge.root / "r1"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "rsa", "-b", "1024", "-N", "", "-f", str(rsa)],
        check=True, capture_output=True, timeout=60,
    )  # fmt: skip
    blob = (ge.root / "r1.pub").read_text().split()[1]
    public = f"ssh-rsa {blob}" if kind == "rsa1024" else f"ssh-ed25519 {blob}"
    # Act
    code = _code(_certify, engine, public)
    # Assert
    assert code == 2


HOLDER = """
import sys, time
from scitex_security.secret._use_ssh import _agent_holding
with _agent_holding(open(sys.argv[1], "rb").read()) as env:
    print(env["SSH_AUTH_SOCK"], flush=True)
    time.sleep(120)
"""


def test_the_private_agent_dies_with_a_killed_keeper(ge):
    # Arrange: a process holding the CA key in its private agent is killed
    key = new_key(ge.root / "holder-ca", "dummy-ca")
    env = dict(os.environ, PYTHONPATH=str(SRC))
    holder = subprocess.Popen(
        [sys.executable, "-c", HOLDER, str(key)], stdout=subprocess.PIPE, env=env
    )
    sock = holder.stdout.readline().decode().strip()
    pattern = f"ssh-agent -D -a {sock}"
    # Act
    holder.send_signal(signal.SIGKILL)
    holder.wait(timeout=10)
    deadline = time.monotonic() + 30  # ssh-agent checks its command every 10 s
    alive = True
    while alive and time.monotonic() < deadline:
        alive = (
            subprocess.run(["pgrep", "-f", pattern], capture_output=True).returncode
            == 0
        )
        time.sleep(0.1)
    subprocess.run(["pkill", "-f", pattern], capture_output=True)  # never leave one
    subprocess.run(["rm", "-rf", os.path.dirname(sock)], capture_output=True)
    # Assert
    assert alive is False


def test_the_ca_key_leaves_memory_as_soon_as_the_signature_returns(ge):
    # Arrange
    from scitex_security.secret._use_ssh import _agent_holding

    key = new_key(ge.root / "short-ca", "dummy-ca").read_bytes()
    # Act
    with _agent_holding(key) as env:
        sock = env["SSH_AUTH_SOCK"]
    time.sleep(0.5)
    left = subprocess.run(["pgrep", "-f", sock], capture_output=True).stdout.split()
    # Assert
    assert left == []
