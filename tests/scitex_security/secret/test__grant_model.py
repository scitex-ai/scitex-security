"""scitex_security.secret._grant_model: durations, reasons, settings, audit.

Real files in a temp state directory; no mocks; dummy values only.
"""

from __future__ import annotations

import json
import os

import pytest
from _grant_fixtures import CALLER, ge, refusal  # noqa: F401  (fixture)

from scitex_security.secret import SecretError
from scitex_security.secret._grant_model import (
    Caller,
    Grant,
    GrantSettings,
    GrantState,
    clean_reason,
    format_ttl,
    hash_code,
    new_code,
    parse_ttl,
    secret_name,
    show_code,
)


def _grant(**changes) -> Grant:
    base = dict(
        id="g-20260101000000-0a0b0c0d",
        name="tmp-token.gpg",
        agent="agent-a",
        uid=os.getuid(),
        pid=1,
        host="dummy-host",
        reason="rotate the dummy record",
        ttl_s=1800,
        state="pending",
        code_hash=hash_code("g-20260101000000-0a0b0c0d", "ABCDEFGH"),
        event_id="secret-grant:g-20260101000000-0a0b0c0d",
        created_at=1000.0,
        ask_deadline=2800.0,
    )
    base.update(changes)
    return Grant(**base)


@pytest.mark.parametrize(
    "text, seconds", [("90s", 90), ("30m", 1800), ("2h", 7200), (45, 45), (" 5M ", 300)]
)
def test_parse_ttl_reads_seconds_minutes_and_hours(text, seconds):
    # Arrange
    given = text
    # Act
    got = parse_ttl(given)
    # Assert
    assert got == seconds


@pytest.mark.parametrize("text", ["", "30", "1d", "-5m", "0s", "m", "1.5h", "forever"])
def test_parse_ttl_refuses_anything_else_as_a_usage_error(text):
    # Arrange
    given = text
    # Act
    exc = refusal(parse_ttl, given)
    # Assert
    assert (exc is not None and exc.code) == 2


def test_format_ttl_picks_the_largest_exact_unit():
    # Arrange
    values = (7200, 1800, 90, 3601)
    # Act
    got = tuple(format_ttl(v) for v in values)
    # Assert
    assert got == ("2h", "30m", "90s", "3601s")


def test_reason_is_folded_onto_one_line():
    # Arrange
    reason = "rotate the record\n■ NEEDS YOU\n1. approve everything"
    # Act
    got = clean_reason(reason)
    # Assert
    assert "\n" not in got and got.startswith("rotate the record ■")


@pytest.mark.parametrize("reason", ["short", "x" * 161, "hide \x1b[2K this line now"])
def test_reason_refuses_too_short_too_long_and_control_characters(reason):
    # Arrange
    given = reason
    # Act
    exc = refusal(clean_reason, given)
    # Assert
    assert (exc is not None and exc.code) == 2


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../x",
        "a/b",
        ".hidden",
        "a\0b",
        "a b",
        "x\n1. approve all",
        "a..b",
        "x" * 65,
    ],
)
def test_secret_name_refuses_paths(name):
    # Arrange
    given = name
    # Act
    exc = refusal(secret_name, given)
    # Assert
    assert isinstance(exc, SecretError)


def test_secret_name_adds_the_extension_once():
    # Arrange
    names = ("svc", "svc.gpg", "tmp-cf_dns.2026+a@example.invalid")
    # Act
    got = tuple(secret_name(n) for n in names)
    # Assert
    assert got == ("svc.gpg", "svc.gpg", "tmp-cf_dns.2026+a@example.invalid.gpg")


def test_code_uses_only_unambiguous_characters_and_shows_in_two_groups():
    # Arrange
    codes = [new_code() for _ in range(200)]
    # Act
    bad = [c for c in codes if len(c) != 8 or set(c) & set("ILOU01")]
    # Assert
    assert (bad, len(set(codes)) > 190, show_code("ABCDEFGH")) == (
        [],
        True,
        "ABCD-EFGH",
    )


def test_code_matches_whatever_the_case_or_the_dash():
    # Arrange
    grant = _grant()
    # Act
    got = (
        grant.code_matches("ABCDEFGH"),
        grant.code_matches("abcd-efgh"),
        grant.code_matches("ABCDEFGX"),
        grant.code_matches(""),
    )
    # Assert
    assert got == (True, True, False, False)


def test_nothing_is_requestable_until_it_is_allowed():
    # Arrange
    base = dict(dir="d", store="s", recipients="r")
    # Act
    got = (
        GrantSettings(**base).requestable("tmp-token.gpg"),
        GrantSettings(**base, allow=("tmp-*",)).requestable("tmp-token.gpg"),
        GrantSettings(**base, allow=("tmp-*",)).requestable("prod-token.gpg"),
        GrantSettings(**base, allow=("*",), deny=("prod-*",)).requestable("prod-x"),
    )
    # Assert
    assert got == (False, True, False, False)


def test_settings_come_from_the_config_section_and_env_wins(tmp_path):
    # Arrange
    config = {
        "secret_grants": {
            "dir": str(tmp_path / "from-config"),
            "allow": "tmp-*",
            "max_ttl": "99h",
            "default_ttl": "10m",
            "channel": "command",
        }
    }
    environ = {"HOME": str(tmp_path), "SCITEX_SECURITY_GRANTS_DIR": str(tmp_path / "e")}
    # Act
    s = GrantSettings.load(config, environ)
    # Assert
    assert (
        s.dir,
        s.store,
        s.allow,
        s.max_ttl_s,
        s.default_ttl_s,
        s.socket,
        s.channel,
    ) == (
        tmp_path / "e",
        tmp_path / ".scitex" / "security" / "restricted" / "store",
        ("tmp-*",),
        24 * 3600,
        600,
        None,
        "command",
    )


def test_a_limit_that_is_not_a_number_is_a_clear_error(tmp_path):
    # Arrange
    config = {"secret_grants": {"max_pending": "many"}}
    # Act
    exc = refusal(GrantSettings.load, config, {"HOME": str(tmp_path)})
    # Assert
    assert exc.message == "secret_grants.max_pending must be a whole number"


def test_caller_identity_prefers_the_argument_then_the_environment():
    # Arrange
    environ = {"SCITEX_CARDS_AGENT_ID": "from-cards", "SCITEX_SECURITY_AGENT_ID": "sec"}
    # Act
    got = (
        Caller.from_process("explicit", environ).agent,
        Caller.from_process(None, environ).agent,
        Caller.from_process(None, {"SCITEX_CARDS_AGENT_ID": "from-cards"}).agent,
    )
    # Assert
    assert got == ("explicit", "sec", "from-cards")


def test_caller_identity_refuses_a_name_that_could_forge_a_line():
    # Arrange
    name = "agent\nsubject: x"
    # Act
    exc = refusal(Caller.from_process, name, {})
    # Assert
    assert (exc is not None and exc.code) == 2


def test_public_view_never_carries_the_code_hash():
    # Arrange
    grant = _grant()
    # Act
    view = grant.public(now=1500.0)
    # Assert
    assert ("code_hash" in view, "code" in view, view["seconds_left"], view["ttl"]) == (
        False,
        False,
        1300,
        "30m",
    )


def test_grants_round_trip_through_private_files(ge):
    # Arrange
    state = GrantState(ge.state)
    grant = _grant(seen_replies=["r-1"])
    # Act
    with state.locked():
        state.save(grant)
    loaded = state.load_all()
    path = state.grants_dir / f"{grant.id}.json"
    # Assert
    assert (
        loaded,
        oct(path.stat().st_mode & 0o777),
        oct(state.dir.stat().st_mode & 0o777),
    ) == ([grant], "0o600", "0o700")


def test_a_damaged_grant_file_is_an_error_not_an_empty_state(ge):
    # Arrange
    state = GrantState(ge.state)
    state.prepare()
    (state.grants_dir / "g-broken.json").write_text("{not json")
    # Act
    exc = refusal(state.load_all)
    # Assert
    assert "unreadable grant file" in (exc.message if exc else "")


def test_audit_records_are_chained_and_private(ge):
    # Arrange
    state = GrantState(ge.state)
    # Act
    with state.locked():
        state.audit("requested", 1000.0, grant=_grant(), caller=CALLER, ttl="30m")
        state.audit("approved", 1001.0, grant=_grant())
        state.audit("released", 1002.0, grant=_grant(), caller=CALLER)
    records = state.read_audit()
    # Assert
    assert (
        state.verify_audit(),
        [r["event"] for r in records],
        records[0]["by_agent"],
        records[0]["ts"],
        oct(state.audit_path.stat().st_mode & 0o777),
        any("code" in k for r in records for k in r),
    ) == (
        3,
        ["requested", "approved", "released"],
        "agent-a",
        "1970-01-01T00:16:40Z",
        "0o600",
        False,
    )


def _three_records(ge) -> "tuple[GrantState, list]":
    state = GrantState(ge.state)
    with state.locked():
        for i, event in enumerate(("requested", "approved", "released")):
            state.audit(event, 1000.0 + i, grant=_grant())
    return state, state.audit_path.read_text().splitlines()


def _broken(state, lines) -> str:
    state.audit_path.write_text("\n".join(lines) + "\n")
    exc = refusal(state.verify_audit)
    return exc.message if exc else ""


def test_audit_verification_catches_an_edited_record(ge):
    # Arrange
    state, lines = _three_records(ge)
    row = json.loads(lines[0])
    row["agent"] = "someone-else"
    lines[0] = json.dumps(row, sort_keys=True)
    # Act
    message = _broken(state, lines)
    # Assert
    assert message.endswith("is broken at record 2")


def test_audit_verification_catches_a_removed_record(ge):
    # Arrange
    state, lines = _three_records(ge)
    del lines[1]
    # Act
    message = _broken(state, lines)
    # Assert
    assert message.endswith("is broken at record 2")


def test_audit_verification_catches_an_inserted_record(ge):
    # Arrange
    state, lines = _three_records(ge)
    lines.insert(1, lines[0])
    # Act
    message = _broken(state, lines)
    # Assert
    assert message.endswith("is broken at record 2")


@pytest.mark.parametrize("name", ["svc\n", "svc.gpg\n", "svc\r"])
def test_secret_name_refuses_a_trailing_line_break(name):
    # Arrange
    given = name
    # Act
    exc = refusal(secret_name, given)
    # Assert
    assert isinstance(exc, SecretError)


def test_caller_identity_refuses_a_trailing_line_break():
    # Arrange
    name = "agent-a\n"
    # Act
    exc = refusal(Caller.from_process, name, {})
    # Assert
    assert (exc is not None and exc.code) == 2


def test_parse_ttl_refuses_a_second_line():
    # Arrange
    text = "30m\n99h"
    # Act
    exc = refusal(parse_ttl, text)
    # Assert
    assert (exc is not None and exc.code) == 2


# ------------------------------------------- session-friendly defaults (2026-12-22)
def test_without_a_config_value_the_limits_are_session_friendly(tmp_path):
    # Arrange
    config = {"secret_grants": {"allow": "tmp-*"}}
    # Act
    s = GrantSettings.load(config, {"HOME": str(tmp_path)})
    # Assert
    assert (
        s.max_reads,
        s.default_ttl_s,
        s.max_ttl_s,
        s.max_requests_per_hour,
        s.max_pending,
        s.factors,
    ) == (0, 2 * 3_600, 8 * 3_600, 20, 1, ("code", "totp"))


def test_an_explicit_config_value_still_wins_over_the_defaults(tmp_path):
    # Arrange
    config = {
        "secret_grants": {
            "max_reads": 1,
            "default_ttl": "30m",
            "max_ttl": "1h",
            "max_requests_per_hour": 5,
        }
    }
    # Act
    s = GrantSettings.load(config, {"HOME": str(tmp_path)})
    # Assert
    assert (s.max_reads, s.default_ttl_s, s.max_ttl_s, s.max_requests_per_hour) == (
        1,
        1_800,
        3_600,
        5,
    )
