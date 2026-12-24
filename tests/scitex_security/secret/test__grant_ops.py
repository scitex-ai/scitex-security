"""scitex_security.secret._grant_ops: what a client and an administrator may
do, and which ciphertexts the keeper accepts.

Real gpg (keeper and agent keyrings), a real state directory and a fake
approval channel; no mocks; dummy secrets only. Each attack from the
security review is replayed and must fail.
"""

from __future__ import annotations

import base64

import pytest
from _grant_fixtures import (  # noqa: F401
    CALLER,
    HOST_A,
    HOST_B,
    SECRET,
    FakeChannel,
    approved,
    events,
    ge,
    refusal_text,
    stored,
)
from _secret_fixtures import _gpg

from scitex_security.secret import encrypt
from scitex_security.secret._grant_ops import check_recipients, dispatch

REASON = "rotate the dummy record"


def _ciphertext(ge, name: str, recipient_dir) -> dict:
    """A ``put`` payload for ``name`` encrypted to the keys in a directory."""
    work = ge.root / "outgoing"
    work.mkdir(exist_ok=True)
    path = encrypt(name, SECRET, store=work, recipient_dir=recipient_dir).path
    return {
        "name": name,
        "ciphertext_b64": base64.b64encode(path.read_bytes()).decode(),
    }


def _keys_with_an_extra_recipient(ge):
    """The keeper's key directory as an agent could leave it: with its own
    key added next to the keeper's."""
    keys = ge.root / "tampered-keys"
    for who, home, fpr in (
        ("keeper", ge.keeper_home, None),
        ("agent", ge.agent_home, ge.agent_fpr),
    ):
        d = keys / who
        d.mkdir(parents=True)
        fpr = fpr or (ge.recipients / "keeper" / "fingerprint").read_text().strip()
        (d / "fingerprint").write_text(fpr + "\n")
        (d / "public.asc").write_text(_gpg(home, "--armor", "--export", fpr))
    return keys


@pytest.mark.parametrize("op", ["put", "retire"])
def test_a_client_cannot_store_or_retire(stored, op):
    # Arrange
    engine = stored.engine(FakeChannel())
    before = (stored.store / "tmp-token.gpg").read_bytes()
    payload = dict(
        _ciphertext(stored, "tmp-token.gpg", stored.recipients), replace=True
    )
    # Act
    text = refusal_text(dispatch, engine, op, payload, CALLER, admin=False)
    # Assert
    assert (
        text,
        (stored.store / "tmp-token.gpg").read_bytes() == before,
        events(engine)[-1],
    ) == (
        f"{op}: this operation is for the operator, on the keeper host itself",
        True,
        "operation-refused",
    )


def test_an_administrator_stores_a_ciphertext_for_the_pinned_key(ge):
    # Arrange
    engine = ge.engine(FakeChannel())
    payload = _ciphertext(ge, "tmp-token.gpg", ge.recipients)
    # Act
    out = dispatch(engine, "put", payload, CALLER, admin=True)
    # Assert
    assert (out["name"], (ge.store / "tmp-token.gpg").is_file(), events(engine)) == (
        "tmp-token.gpg",
        True,
        ["stored"],
    )


def test_a_ciphertext_with_one_recipient_too_many_is_refused(ge):
    # Arrange: H1. Encrypted to the keeper AND to an agent's own key.
    engine = ge.engine(FakeChannel())
    payload = _ciphertext(ge, "tmp-token.gpg", _keys_with_an_extra_recipient(ge))
    # Act
    text = refusal_text(dispatch, engine, "put", payload, CALLER, admin=True)
    # Assert
    assert (text, (ge.store / "tmp-token.gpg").exists()) == (
        "put: the ciphertext is not encrypted to exactly the pinned keys "
        "(2 recipient(s) found, 1 of them not pinned)",
        False,
    )


def test_the_pinned_fingerprints_of_the_config_win_over_the_key_directory(ge):
    # Arrange: H1. The directory was tampered with, the config was not.
    keeper_fpr = (ge.recipients / "keeper" / "fingerprint").read_text().strip()
    tampered = _keys_with_an_extra_recipient(ge)
    engine = ge.engine(
        FakeChannel(), recipients=tampered, recipient_fingerprints=(keeper_fpr,)
    )
    payload = _ciphertext(ge, "tmp-token.gpg", tampered)
    # Act
    text = refusal_text(dispatch, engine, "put", payload, CALLER, admin=True)
    # Assert
    assert text.startswith("put: the ciphertext is not encrypted to exactly")


def test_a_ciphertext_is_checked_without_being_stored_first(ge):
    # Arrange
    path = encrypt("tmp-x.gpg", SECRET, store=ge.root, recipient_dir=ge.recipients).path
    # Act
    result = check_recipients(path, ge.settings)
    # Assert
    assert result is None


def test_replacing_a_secret_closes_the_grants_asked_for_the_old_one(approved):
    # Arrange
    env, engine, _channel, _clock, grant = approved
    payload = dict(_ciphertext(env, "tmp-token.gpg", env.recipients), replace=True)
    # Act
    out = dispatch(engine, "put", payload, CALLER, admin=True)
    text = refusal_text(engine.read, "tmp-token", CALLER)
    # Assert
    assert (out["revoked"], "is revoked" in text) == ([grant.id], True)


def test_a_client_sees_and_revokes_only_its_own_grants(stored):
    # Arrange: K2. Two hosts each hold a pending grant.
    stored.put("tmp-other.gpg")
    engine = stored.engine(FakeChannel())
    engine.request("tmp-token", REASON, "30m", HOST_A)
    engine.request("tmp-other", REASON, "30m", HOST_B)
    # Act
    seen = dispatch(
        engine, "status", {"everyone": True, "all": True}, HOST_B, admin=False
    )
    closed = dispatch(engine, "revoke", {"all": True}, HOST_B, admin=False)
    left = [g.name for g in engine.status()]
    # Assert
    assert (
        [g["name"] for g in seen["grants"]],
        [g["name"] for g in closed["grants"]],
        left,
    ) == (["tmp-other.gpg"], ["tmp-other.gpg"], ["tmp-token.gpg"])


def test_an_administrator_sees_and_revokes_everything(stored):
    # Arrange
    stored.put("tmp-other.gpg")
    engine = stored.engine(FakeChannel())
    engine.request("tmp-token", REASON, "30m", HOST_A)
    engine.request("tmp-other", REASON, "30m", HOST_B)
    # Act
    seen = dispatch(engine, "status", {"everyone": True}, CALLER, admin=True)
    closed = dispatch(engine, "revoke", {"all": True}, CALLER, admin=True)
    # Assert
    assert (len(seen["grants"]), len(closed["grants"]), engine.status()) == (2, 2, [])


def test_history_is_operator_only(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    engine.request("tmp-token", REASON, "30m", HOST_A)
    # Act
    message = refusal_text(dispatch, engine, "history", {}, HOST_B)
    # Assert
    assert "for the operator, on the keeper host itself" in message


def test_history_returns_recent_projection_without_payloads(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    grant = engine.request("tmp-token", REASON, "30m", HOST_A)
    with engine.state.locked():
        engine.state.audit(
            "used",
            engine.clock(),
            grant=grant,
            caller=HOST_A,
            op="http.forward",
            reason=REASON,
            body="fake request body",
        )

    # Act
    history = dispatch(engine, "history", {"limit": 1}, CALLER, admin=True)
    # Assert
    assert (
        history["total"] > 1,
        [(event["grant"], event["event"], event["op"]) for event in history["events"]],
        history["events"][0].keys().isdisjoint({"reason", "body", "prev"}),
    ) == (True, [(grant.id, "used", "http.forward")], True)


def test_history_fails_if_the_audit_log_is_modified(stored):
    # Arrange
    engine = stored.engine(FakeChannel())
    engine.request("tmp-token", REASON, "30m", HOST_A)
    with engine.state.audit_path.open("a") as stream:
        stream.write("{}\n")

    # Act
    message = refusal_text(dispatch, engine, "history", {}, CALLER, admin=True)
    # Assert
    assert "is broken at record" in message


def test_storing_a_retired_name_again_keeps_its_use_policy(stored):
    # Arrange: a use-only secret is retired, then stored again without a policy
    from _use_fixtures import store

    engine = stored.engine(FakeChannel())
    policy = {"http": {"upstream": "https://api.example.org", "allow": ["GET /zones"]}}
    store(stored, engine, "tmp-api", b"dummy-token-0123456789", policy)
    dispatch(engine, "retire", {"name": "tmp-api"}, CALLER, admin=True)
    # Act
    again = store(stored, engine, "tmp-api", b"dummy-token-9876543210", None)
    # Assert
    assert again["release"] == "never"


def test_cleaning_up_retired_files_does_not_make_a_name_releasable(stored):
    # Arrange: retire a use-only secret, then remove everything under .retired/
    import shutil

    from _use_fixtures import store

    engine = stored.engine(FakeChannel())
    policy = {"http": {"upstream": "https://api.example.org", "allow": ["GET /zones"]}}
    store(stored, engine, "tmp-api", b"dummy-token-0123456789", policy)
    dispatch(engine, "retire", {"name": "tmp-api"}, CALLER, admin=True)
    shutil.rmtree(stored.store / ".retired")
    # Act
    again = store(stored, engine, "tmp-api", b"dummy-token-9876543210", None)
    # Assert
    assert again["release"] == "never"
