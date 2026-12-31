"""Run the assignment and scope cases against the Keeper, local HTTPS and GPG."""

import io
import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from _grant_fixtures import ge  # noqa: F401
from _use_fixtures import REASON, approve, keeper_engine, op, store
from _use_upstream import TOKEN, http_policy, upstreams  # noqa: F401

from scitex_security.secret._common import SecretError
from scitex_security.secret._grant_broker import PROTOCOL_VERSION, _answer
from scitex_security.secret._grant_client import relay
from scitex_security.secret._grant_model import Caller

NAME = "bound-example"
OWNER = Caller("alice", 10, 11, client="alpha-g1", fixed_agent=True)


def setup_slot(ge, upstreams):
    ca, server, *_ = upstreams
    engine, channel, clock = keeper_engine(
        ge, ca, allow=(NAME,), max_requests_per_hour=100, enforce_github_admin=True
    )
    store(ge, engine, NAME, TOKEN, http_policy(server.port))
    return engine, channel, clock, server


def assigned(engine, owner, generation):
    rule = dict(
        agent=owner.agent,
        client=owner.client,
        uid=owner.uid,
        generation=generation,
        method="GET",
        path="/zones/z1",
        reason=REASON,
    )
    return type(engine)(
        replace(engine.settings, bound_http={NAME: rule}), engine.channel, engine.clock
    )


def send(engine, caller, grant, **changes):
    fields = dict(method="GET", path="/zones/z1", reason=REASON, grant_id=grant.id)
    fields.update(changes)
    return op(engine, NAME, "http.bound", caller, **fields)["status"]


def cancel(engine, caller, target):
    return engine.revoke(target, caller, own_only=True)


def test_reassignment_blocks_use_and_revoke(ge, upstreams):  # noqa: F811
    # Arrange
    engine, channel, _, server = setup_slot(ge, upstreams)
    owner = OWNER
    engine = assigned(engine, owner, 1)
    sent = 0
    # Act
    for action in ("use", "revoke"):
        for change in ("generation", "agent", "client", "uid"):
            old = approve(engine, channel, NAME, owner)
            generation = int(owner.client.split("-g")[1]) + 1
            client = owner.client.split("-g")[0]
            if change == "client":
                client = "beta" if client == "alpha" else "alpha"
            new = replace(
                owner,
                client=f"{client}-g{generation}",
                uid=owner.uid + (change == "uid"),
                agent=f"agent{generation}" if change == "agent" else owner.agent,
            )
            previous = engine
            engine = assigned(engine, new, generation)
            fresh = approve(engine, channel, NAME, new)
            with pytest.raises(SecretError):
                previous.request(NAME, REASON, "5m", owner)
            for who, grant in ((owner, old), (new, old), (owner, fresh)):
                if action == "use":
                    with pytest.raises(SecretError):
                        send(engine, who, grant)
                elif cancel(engine, who, grant.id):
                    pytest.fail("cross-assignment cancellation")
            if action == "use":
                if send(engine, new, fresh) != 200:
                    pytest.fail("approved use refused")
                sent += 1
                with pytest.raises(SecretError):
                    send(engine, new, fresh)
            elif len(cancel(engine, new, fresh.id)) != 1 or cancel(
                engine, new, fresh.id
            ):
                pytest.fail("cancellation was not single use")
            owner = new
    # Assert
    assert len(server.seen()) == sent == 4


def via_relay(ge, engine, owner, grant, fixed):
    """The real relay and broker meet on a private temporary Unix socket."""
    fields = dict(
        op="http.bound",
        name=NAME,
        v=PROTOCOL_VERSION,
        grant_id=grant.id,
        reason=REASON,
        method="GET",
        path="/zones/z1",
        agent=owner.agent,
        fixed_agent=True,
        client=owner.client,
    )
    return exchange(ge, engine, owner, fixed, fields)


def exchange(ge, engine, owner, fixed, fields, script=None, swap=None):
    roles = dict(allowed={owner.uid}, admin=set(), review=set(), relay={owner.uid})
    path = str(ge.tmpdir / f"s{sum(p.is_socket() for p in ge.tmpdir.iterdir())}")
    with socket.socket(socket.AF_UNIX) as listener:
        listener.settimeout(5)
        listener.bind(path)
        listener.listen()

        def serve():
            with listener.accept()[0] as conn:
                if swap:
                    swap.replace(script)
                _answer(engine, conn, roles)

        with ThreadPoolExecutor(1) as pool:
            serving = pool.submit(serve)
            out = io.BytesIO()
            relay(
                path,
                io.BytesIO(json.dumps(fields).encode()),
                out,
                client=owner.client,
                agent=fixed,
                reviewed_script=script,
            )
            serving.result()
            return json.loads(out.getvalue())


def test_bound_scope_rejects_changes(ge, upstreams):  # noqa: F811
    # Arrange
    engine, channel, _, server = setup_slot(ge, upstreams)
    owner = replace(OWNER, uid=os.getuid())
    with pytest.raises(SecretError):
        engine.request(NAME, REASON, "5m", owner)
    engine = assigned(engine, owner, 1)
    other = replace(owner, agent="other")
    for who in (
        other,
        replace(owner, uid=11),
        replace(owner, fixed_agent=False),
        replace(owner, client=""),
        replace(owner, client="other-g1"),
    ):
        with pytest.raises(SecretError):
            engine.request(NAME, REASON, "5m", who)
    with pytest.raises(SecretError):
        engine.request(NAME, "another operation", "5m", owner)
    grant = approve(engine, channel, NAME, owner)
    # Act
    for change in (
        dict(grant_id="wrong"),
        dict(reason="another operation"),
        dict(method="POST"),
        dict(path="/zones/z2"),
        dict(query="a=b"),
        dict(body_b64="YQ=="),
        dict(headers=[["Accept", "text/plain"]]),
    ):
        with pytest.raises(SecretError):
            send(engine, owner, grant, **change)
    for operation in ("read", "http.forward", "ssh.certify"):
        with pytest.raises(SecretError):
            op(engine, NAME, operation, owner, method="GET", path="/zones/z1")
    with pytest.raises(SecretError):
        op(engine, "bound-other", "http.bound", owner, grant_id=grant.id)
    if (
        engine.status(other)
        or cancel(engine, other, grant.id)
        or cancel(engine, owner, NAME)
    ):
        pytest.fail("unauthorized status or broad cancellation")
    if via_relay(ge, engine, owner, grant, None).get("ok"):
        pytest.fail("self-declared identity accepted")
    result = via_relay(ge, engine, owner, grant, owner.agent)
    if grant.id not in channel.asked[-1].use or result.get("status") != 200:
        pytest.fail("operation or approval mismatch")
    with pytest.raises(SecretError):
        send(engine, owner, grant)
    # Assert
    assert len(server.seen()) == 1


def test_pending_and_approved_handover(ge, upstreams):  # noqa: F811
    # Arrange
    base, channel, clock, server = setup_slot(ge, upstreams)
    owner = OWNER
    engine = assigned(base, owner, 1)
    # Act
    for generation, approved in enumerate((False, False, True, True), 2):
        old = engine.request(NAME, REASON, "1m", owner)
        channel.approve(channel.asked[-1])
        if approved:
            engine.poll(force=True)
        owner = replace(
            owner,
            client=f"alpha-g{generation}",
            agent=owner.agent if generation % 2 == 0 else f"agent{generation}",
        )
        engine = assigned(base, owner, generation)
        engine.poll(force=True)
        if engine.status():
            pytest.fail("retired grant still live")
        fresh = approve(engine, channel, NAME, owner)
        with pytest.raises(SecretError):
            send(engine, owner, old)
        send(engine, owner, fresh)
    for approved in (False, True):
        old = engine.request(NAME, REASON, "1m", owner)
        if approved:
            channel.approve(channel.asked[-1])
            engine.poll(force=True)
        clock.advance(60 if approved else engine.settings.approval_window_s + 600)
        with pytest.raises(SecretError):
            send(engine, owner, old)
        send(engine, owner, approve(engine, channel, NAME, owner))
    # Assert
    assert len(server.seen()) == 6


@pytest.mark.parametrize("stem", ["bound-x", "github-admin-x"])
def test_disabled_binding_preserves_legacy_reads(ge, stem):  # noqa: F811
    # Arrange
    engine, channel, _ = keeper_engine(ge, allow=(stem,), enforce_github_admin=False)
    ge.put(stem + ".gpg", TOKEN)
    # Act
    approve(engine, channel, stem, OWNER)
    reusable = all(engine.read(stem, OWNER) == TOKEN for _ in range(2))
    # Assert
    assert reusable


def test_reviewed_script_is_single_use(ge):  # noqa: F811
    # Arrange
    import hashlib
    import time

    from scitex_security.secret._grant_mail_text import compose

    stem = "github-admin-example"
    script = ge.tmpdir / "private-example.sh"
    # Only an exit code crosses the relay. The script checks the argument and
    # presence of the dummy credential without ever emitting it.
    data = (
        b'test "$#" = 1 && test "$1" = RUN && test -n "$GH_TOKEN" || exit 99\nexit 23\n'
    )
    digest = hashlib.sha256(data).hexdigest()
    script.write_bytes(data)
    other = ge.tmpdir / "replacement"
    other.write_bytes(data.replace(b"23", b"24"))
    owner = replace(OWNER, uid=os.getuid())
    engine, channel, clock = keeper_engine(ge, allow=(stem,))
    clock.now = time.time()
    ge.put(stem + ".gpg", TOKEN)
    legacy = approve(engine, channel, stem, owner)
    if engine.read(stem, owner) != TOKEN or engine.read(stem, owner) != TOKEN:
        pytest.fail("default changed")
    settings = replace(engine.settings, enforce_github_admin=True)
    engine = type(engine)(settings, channel, clock)
    with pytest.raises(SecretError):
        engine.read(stem, owner)
    with pytest.raises(SecretError):
        engine.request(stem, REASON, "5m", owner)
    rule = dict(
        uid=owner.uid,
        client=owner.client,
        agent=owner.agent,
        generation=1,
        sha256=digest,
        reason=REASON,
    )
    engine = type(engine)(replace(settings, bound_script={stem: rule}), channel, clock)

    def request():
        fields = dict(
            op="script.request",
            name=stem,
            reason=REASON,
            ttl="5m",
            script_sha=digest,
            v=PROTOCOL_VERSION,
        )
        grant = exchange(ge, engine, owner, owner.agent, fields, script)["grant"]
        channel.approve(channel.asked[-1])
        engine.poll(force=True)
        return dict(
            op="script.bound",
            name=stem,
            grant_id=grant["id"],
            reason=REASON,
            script_sha=digest,
            v=PROTOCOL_VERSION,
        )

    # Act
    with pytest.raises(SecretError):
        engine.request(stem, REASON, "5m", owner, script_sha="0" * 64)
    fields = request()
    _, text = compose(channel.asked[-1], "ja")
    if script.name in text or not all(
        t in text for t in (owner.agent, REASON, digest[:12], "RUN", "5分")
    ):
        pytest.fail("approval description mismatch")
    with pytest.raises(SecretError):
        engine.read(stem, owner)
    with pytest.raises(SecretError):
        exchange(ge, engine, owner, "other", fields, script)
    with pytest.raises(SecretError):
        exchange(
            ge, engine, replace(owner, client="alpha-g0"), owner.agent, fields, script
        )
    with pytest.raises(SecretError):
        exchange(
            ge, engine, owner, owner.agent, dict(fields, grant_id=legacy.id), script
        )
    with pytest.raises(SecretError, match="digest mismatch"):
        relay(
            "unused",
            io.BytesIO(json.dumps(fields).encode()),
            io.BytesIO(),
            client=owner.client,
            agent=owner.agent,
            reviewed_script=other,
        )
    result = exchange(ge, engine, owner, owner.agent, fields, script, other)
    script.write_bytes(data)
    with pytest.raises(SecretError, match="consumed"):
        exchange(ge, engine, owner, owner.agent, fields, script)
    fields = request()
    clock.advance(301)
    with pytest.raises(SecretError, match="expired"):
        exchange(ge, engine, owner, owner.agent, fields, script)
    # Assert
    assert result == {"ok": True, "status": 23}
