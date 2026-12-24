"""scitex_security.secret._use_proxy: the local endpoint answers only its owner.

A REAL keeper process with an approved grant and a REAL ``serve-proxy``
process. Default mode: a Unix socket in a 0700 directory, with the caller
taken from the kernel (SO_PEERCRED). ``--tcp``: a key header read from a
0600 file, never a key in the URL. Another Unix user, a missing or wrong key,
or a forged Host gets nothing forwarded. No mocks; dummy secrets only.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from _grant_fixtures import ge  # noqa: F401
from _grant_keeper_fixtures import keeper, start_keeper  # noqa: F401
from _use_fixtures import unix_http
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

NAME = "tmp-api"
REASON = "update the dummy record"


def _can_run_as_nobody() -> bool:
    if shutil.which("sudo") is None:
        return False
    probe = ["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-c", "pass"]
    return subprocess.run(probe, capture_output=True, timeout=20).returncode == 0


@pytest.fixture
def granted(ge, upstreams, start_keeper):
    """(keeper, upstream): an approved grant for a use-only secret."""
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
    return k, good


def _serve(k, *extra):
    proxy = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "scitex_security",
            "secret",
            "serve-proxy",
            NAME,
            *extra,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=k.agent_env,
    )
    lines = [proxy.stdout.readline().decode().strip()]
    if extra:
        lines.append(proxy.stdout.readline().decode().strip())
    return proxy, lines


@pytest.fixture
def unix_proxy(granted):
    k, good = granted
    proxy, (sock,) = _serve(k)
    try:
        yield sock, good
    finally:
        proxy.terminate()
        proxy.wait(timeout=10)


@pytest.fixture
def tcp_proxy(granted):
    k, good = granted
    proxy, (base, key_file) = _serve(k, "--tcp")
    try:
        yield base, Path(key_file), good
    finally:
        proxy.terminate()
        proxy.wait(timeout=10)


def test_the_owner_is_served_on_the_unix_socket(unix_proxy):
    # Arrange
    sock, good = unix_proxy
    # Act
    status, _ = unix_http(sock, "GET", "/zones/z1")
    # Assert
    assert (status, len(good.seen())) == (200, 1)


def test_the_socket_lives_in_a_private_directory(unix_proxy):
    # Arrange
    sock, _ = unix_proxy
    # Act
    mode = os.stat(os.path.dirname(sock)).st_mode & 0o777
    # Assert
    assert mode == 0o700


@pytest.mark.skipif(
    not _can_run_as_nobody(), reason="cannot run as another user (sudo -n)"
)
def test_another_unix_user_is_refused_by_the_kernel_check(unix_proxy):
    # Arrange: even with the directory opened up, the peer check refuses
    sock, good = unix_proxy
    os.chmod(os.path.dirname(sock), 0o711)
    os.chmod(sock, 0o666)
    code = (
        "import socket\n"
        "s=socket.socket(socket.AF_UNIX);s.settimeout(20)\n"
        f"s.connect({sock!r})\n"
        "s.sendall(b'GET /zones/z1 HTTP/1.1\\r\\nHost: local\\r\\n\\r\\n')\n"
        "print(s.recv(100).split(b' ')[1].decode())\n"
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


def _get(url: str, headers: dict) -> int:
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


def _key_header(key_file: Path) -> dict:
    name, _, value = key_file.read_text().strip().partition(": ")
    return {name: value}


def test_tcp_mode_needs_the_key_header_and_keeps_it_out_of_urls(tcp_proxy):
    # Arrange
    base, key_file, good = tcp_proxy
    # Act
    without = _get(f"{base}/zones/z1", {})
    wrong = _get(f"{base}/zones/z1", {"X-Scitex-Proxy-Key": "not-the-key"})
    right = _get(f"{base}/zones/z1", _key_header(key_file))
    # Assert: the printed base URL holds no key
    assert (
        without,
        wrong,
        right,
        base.count("/"),
        oct(key_file.stat().st_mode)[-3:],
    ) == (
        403,
        403,
        200,
        2,
        "600",
    )


def test_tcp_mode_refuses_a_forged_host_even_with_the_key(tcp_proxy):
    # Arrange
    base, key_file, good = tcp_proxy
    headers = dict(_key_header(key_file), Host="attacker.example")
    # Act
    status = _get(f"{base}/zones/z1", headers)
    # Assert
    assert (status, good.seen()) == (403, [])


@pytest.mark.parametrize("tcp", [False, True], ids=["unix", "tcp"])
def test_sigterm_while_announcing_the_socket_still_removes_the_directory(tcp):
    # Arrange: a caller stops the proxy the moment it has read the socket,
    # i.e. while on_ready is still running (the race seen on py3.11 CI).
    import signal

    from scitex_security.secret._use_proxy import serve

    seen = []

    def ready(where, directory):
        seen.append(directory)
        os.kill(os.getpid(), signal.SIGTERM)  # handled right after kill returns
        raise AssertionError("SIGTERM did not stop the proxy")

    previous = signal.getsignal(signal.SIGTERM)
    # Act
    try:
        serve(NAME, None, tcp, ready)
        stopped = None
    except SystemExit as exc:
        stopped = exc.code
    # Assert
    assert (
        stopped,
        os.path.exists(seen[0]),
        signal.getsignal(signal.SIGTERM) is previous,
    ) == (0, False, True)


def test_stopping_the_proxy_removes_its_private_directory(granted):
    # Arrange
    k, _ = granted
    proxy, (sock,) = _serve(k)
    directory = os.path.dirname(sock)
    # Act
    proxy.terminate()
    proxy.wait(timeout=10)
    # Assert
    assert os.path.exists(directory) is False
