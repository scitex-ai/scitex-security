"""scitex_security.keeper._migrate: the migrate-names plan (built from
fixture facts; nothing touches the host)."""

from __future__ import annotations

import pytest
from ._keeper_fixtures import OLD_UNIT_CAT, Runner, pw_lookup

from scitex_security.keeper._discover import discover, parse_unit
from scitex_security.keeper._migrate import (
    Facts,
    Plan,
    Step,
    apply_plan,
    build_plan,
    new_unit_text,
    replacements,
    rewrite,
)
from scitex_security.secret._common import SecretError

KEYS = (
    "/home/gc-scitex-compute-01/.ssh/authorized_keys",
    'command="/opt/scitex-grants/venv/bin/scitex-security secret relay-grants '
    '--socket /run/scitex-grants/keeper.sock --client gc-01" ssh-ed25519 AAAA\n',
)


def _facts(**over):
    dep = discover(
        Runner(units={"scitex-security-grants.service": OLD_UNIT_CAT}),
        pw_lookup({"scitex-grants": "/var/lib/scitex-grants"}),
        lambda p: True,
    )
    base = dict(
        dep=dep,
        is_root=True,
        new_user_exists=False,
        new_unit_exists=False,
        supplementary_groups=(),
        existing_dirs=("/opt/scitex-grants", "/var/lib/scitex-grants"),
        taken_dirs=(),
        references=(KEYS,),
    )
    base.update(over)
    return Facts(**base)


def _commands(plan):
    return [" ".join(s.argv) for s in plan.steps if s.argv]


def test_plan_commands_in_order():
    # Arrange
    facts = _facts(supplementary_groups=("ssl-cert",))
    # Act
    plan = build_plan(facts)
    # Assert
    assert (plan.blockers, _commands(plan)) == (
        [],
        [
            "systemctl stop scitex-security-grants.service",
            "sudo -u scitex-grants -H gpgconf --kill all",
            "useradd --system --no-create-home --home-dir /var/lib/scitex-security "
            "--shell /usr/sbin/nologin --gid scitex-grants --groups ssl-cert "
            "scitex-security",
            "usermod --lock scitex-security",
            "mv -T /opt/scitex-grants /opt/scitex-security",
            "chown -R --from=scitex-grants scitex-security /opt/scitex-security",
            "mv -T /var/lib/scitex-grants /var/lib/scitex-security",
            "chown -R --from=scitex-grants scitex-security /var/lib/scitex-security",
            "systemctl disable scitex-security-grants.service",
            "systemctl daemon-reload",
            "systemctl enable --now scitex-security-keeper.service",
            "systemctl is-active scitex-security-keeper.service",
        ],
    )


def test_plan_writes_new_unit_files_and_fixes_references():
    # Arrange
    facts = _facts()
    # Act
    titles = [s.title for s in build_plan(facts).steps if s.action]
    # Assert
    assert titles == [
        "write the rollback note /root/scitex-security-keeper-migrate-rollback.txt",
        "fix the paths inside /opt/scitex-security/venv/bin",
        f"keep {KEYS[0]}.pre-migrate",
        f"rewrite the paths in {KEYS[0]}",
        "write /etc/systemd/system/scitex-security-keeper.service",
        "write /etc/systemd/system/scitex-security-keeper.service.d/override.conf",
    ]


def test_old_account_is_only_removed_by_hand():
    # Arrange
    plan = build_plan(_facts())
    # Act
    manual = plan.manual
    # Assert
    assert (
        manual[0].startswith("userdel scitex-grants "),
        any("userdel" in c for c in _commands(plan)),
    ) == (True, False)


def test_new_unit_keeps_the_socket_group():
    # Arrange
    dep = _facts().dep
    # Act
    info = parse_unit(new_unit_text(OLD_UNIT_CAT, dep), "new.service")
    # Assert
    assert (
        info.user,
        info.group,
        info.runtime_dir,
        str(info.exec_path),
        str(info.socket),
    ) == (
        "scitex-security",
        "scitex-grants",
        "scitex-security",
        "/opt/scitex-security/venv/bin/scitex-security",
        "/run/scitex-security/keeper.sock",
    )


@pytest.mark.parametrize(
    "over, needle",
    [
        ({"is_root": False}, "run it as root"),
        ({"new_user_exists": True}, "already exists"),
        ({"new_unit_exists": True}, "scitex-security-keeper.service already exists"),
        ({"taken_dirs": ("/opt/scitex-security",)}, "/opt/scitex-security already"),
    ],
)
def test_plan_refuses_unsafe_hosts(over, needle):
    # Arrange
    facts = _facts(**over)
    # Act
    blockers = build_plan(facts).blockers
    # Assert
    assert any(needle in b for b in blockers)


def test_plan_refuses_without_the_old_unit():
    # Arrange
    dep = discover(
        Runner(),
        pw_lookup({"scitex-grants": "/var/lib/scitex-grants"}),
        lambda p: True,
    )
    # Act
    blockers = build_plan(_facts(dep=dep)).blockers
    # Assert
    assert any("is not installed" in b for b in blockers)


def test_dry_run_lines_show_every_step_and_the_manual_end():
    # Arrange
    plan = build_plan(_facts())
    # Act
    lines = plan.lines()
    # Assert
    assert (
        sum(1 for line in lines if line[:2].strip().isdigit()),
        "after the new service is verified active, by hand:" in lines,
    ) == (len(plan.steps), True)


def test_apply_refuses_with_blockers():
    # Arrange
    plan = build_plan(_facts(is_root=False))
    runner = Runner()
    # Act
    # Assert
    with pytest.raises(SecretError, match="refusing to migrate"):
        apply_plan(plan, runner)


def test_apply_stops_at_the_first_failure():
    # Arrange
    plan = Plan(
        steps=[
            Step("a", ["true"]),
            Step("b", ["false"]),
            Step("c", ["never"]),
        ],
        rollback=["undo"],
    )
    runner = Runner(answers={("false",): (1, "")})
    # Act
    try:
        apply_plan(plan, runner)
        outcome = "ran through"
    except SecretError as exc:
        outcome = exc.message.split(" (")[0]
    # Assert
    assert (outcome, runner.calls) == ("step 2 failed", [["true"], ["false"]])


def test_apply_waits_for_active():
    # Arrange
    answers = iter([(3, "activating\n"), (0, "active\n")])
    calls = []

    def runner(argv):
        calls.append(argv)
        return next(answers)

    plan = Plan(steps=[Step("v", ["systemctl", "is-active", "u"])])
    # Act
    apply_plan(plan, runner, sleep=lambda s: None)
    # Assert
    assert len(calls) == 2


def test_relay_forced_commands_follow_the_new_paths():
    # Arrange
    pairs = replacements(_facts().dep)
    # Act
    text = rewrite(KEYS[1], pairs)
    # Assert
    assert ("scitex-grants" in text, "/run/scitex-security/keeper.sock" in text) == (
        False,
        True,
    )


def test_rollback_restores_edited_files_from_their_copies():
    # Arrange
    plan = build_plan(_facts())
    # Act
    restore = [r for r in plan.rollback if ".pre-migrate" in r]
    # Assert
    assert restore == [f"cp -pf {KEYS[0]}.pre-migrate {KEYS[0]}"]


# EOF
