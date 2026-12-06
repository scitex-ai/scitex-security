"""scitex_security.secret._use_proxy: the local base URL answers only its owner.

A REAL keeper process with an approved grant, a REAL ``serve-proxy``
process, and real HTTP clients: without the base URL's key, with a forged
Host (a web page rebinding a name to 127.0.0.1), or from another Unix user,
nothing reaches the keeper. No mocks; dummy secrets only.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

import pytest
from _grant_fixtures import ge  # noqa: F401
from _grant_keeper_fixtures import keeper, start_keeper  # noqa: F401
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

NAME = "tmp-api"
REASON = "update the dummy record"


@pytest.fixture
def proxy(ge, upstreams, start_keeper):
    """(base URL, upstream): an approved grant and its local proxy."""
    ca, good, *_ = upstreams
    ge.write_config(
        upstream_ca_file=str(ca.pem),
        upstream_private_ok=["127.0.0.1/32", "::1/128"],
        http_timeout="5s",
    )
    k = start_keeper()
    policy = ge.root / "policy.json"
    policy.write_text(json.dumps(http_policy(good.port)))
    k.agent(
        "encrypt",
        "--restricted",
        "-t",
        f"{NAME}.gpg",
        "--policy",
        str(policy),
        data=TOKEN,
    )
    k.agent("request", NAME, "--reason", REASON)
    k.approve()
    served = subprocess.Popen(
        [sys.executable, "-m", "scitex_security", "secret", "serve-proxy", NAME],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=k.agent_env,
    )
    try:
        yield served.stdout.readline().decode().strip(), good
    finally:
        served.terminate()
        served.wait(timeout=10)


def _get(url: str, host: str = "") -> int:
    request = urllib.request.Request(url, headers={"Host": host} if host else {})
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


def test_the_owner_with_the_base_url_is_served(proxy):
    # Arrange
    base, good = proxy
    # Act
    status = _get(f"{base}/zones/z1")
    # Assert
    assert (status, len(good.seen())) == (200, 1)


def test_without_the_base_urls_key_nothing_is_forwarded(proxy):
    # Arrange
    base, good = proxy
    origin = base.rsplit("/", 1)[0]
    # Act
    statuses = [_get(f"{origin}/zones/z1"), _get(f"{origin}/wrongkey/zones/z1")]
    # Assert
    assert (statuses, good.seen()) == ([403, 403], [])


def test_a_forged_host_is_refused_even_with_the_key(proxy):
    # Arrange
    base, good = proxy
    # Act
    status = _get(f"{base}/zones/z1", host="attacker.example")
    # Assert
    assert (status, good.seen()) == (403, [])


def _can_run_as_nobody() -> bool:
    if shutil.which("sudo") is None:
        return False
    probe = ["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-c", "pass"]
    return subprocess.run(probe, capture_output=True, timeout=20).returncode == 0


@pytest.mark.skipif(
    not _can_run_as_nobody(),
    reason="cannot run a process as another Unix user here (sudo -n)",
)
def test_another_unix_user_is_refused_even_with_the_key(proxy):
    # Arrange
    base, good = proxy
    code = (
        "import urllib.request,urllib.error\n"
        f"try:\n print(urllib.request.urlopen({base + '/zones/z1'!r},timeout=20).status)\n"
        "except urllib.error.HTTPError as e:\n print(e.code)\n"
    )
    # Act
    other = subprocess.run(
        ["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c", code],
        capture_output=True,
        timeout=60,
        cwd="/",
    )
    # Assert
    assert (other.stdout.strip(), good.seen()) == (b"403", [])
