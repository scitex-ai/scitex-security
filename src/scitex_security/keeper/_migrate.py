#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/keeper/_migrate.py

"""``keeper migrate-names``: rename the keeper account and unit.

``scitex-grants`` / ``scitex-security-grants.service`` become
``scitex-security`` / ``scitex-security-keeper.service``. The plan is built
from facts gathered on the host (:class:`Facts`) by a pure function, so the
dry run (the default) prints exactly what ``--apply`` would do.

Conservative by design: a new account is created beside the old one (the
socket group is kept, so client accounts keep their access); the old
account and the old unit file are left in place, to be removed by hand only
after the new service is verified active; every edited file keeps a
``.pre-migrate`` copy; a rollback note is written before anything changes.
"""

from __future__ import annotations

import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from ..secret._common import SecretError, say
from ._discover import NEW, OLD, Deployment, Runner

NEW_HOME = Path("/var/lib") / NEW.user
UNIT_DIR = Path("/etc/systemd/system")
ROLLBACK_NOTE = Path("/root/scitex-security-keeper-migrate-rollback.txt")
_UNIT_KEYS = re.compile(
    rf"^(User|RuntimeDirectory|StateDirectory|LogsDirectory)={re.escape(OLD.user)}\s*$",
    re.M,
)


@dataclass(frozen=True)
class Facts:
    """What the plan is built from (gathered by :func:`gather`)."""

    dep: Deployment
    is_root: bool
    new_user_exists: bool
    new_unit_exists: bool
    supplementary_groups: Tuple[str, ...] = ()
    existing_dirs: Tuple[str, ...] = ()  # old dirs present on the host
    taken_dirs: Tuple[str, ...] = ()  # new dirs that already exist
    #: other files naming the old paths: (path, text); keeper config, keys
    references: Tuple[Tuple[str, str], ...] = ()


@dataclass
class Step:
    title: str
    argv: Optional[List[str]] = None
    action: Optional[Callable[[], None]] = None
    allow_fail: bool = False

    def show(self) -> List[str]:
        lines = [self.title]
        if self.argv:
            lines.append("    $ " + " ".join(self.argv))
        return lines


@dataclass
class Plan:
    blockers: List[str] = field(default_factory=list)
    steps: List[Step] = field(default_factory=list)
    manual: List[str] = field(default_factory=list)
    rollback: List[str] = field(default_factory=list)

    def lines(self) -> List[str]:
        out = []
        for b in self.blockers:
            out.append(f"REFUSED: {b}")
        for i, step in enumerate(self.steps, 1):
            first, *rest = step.show()
            out.append(f"{i:2}. {first}")
            out.extend(rest)
        out.append("after the new service is verified active, by hand:")
        out.extend(f"    $ {m}" for m in self.manual)
        return out


def replacements(dep: Deployment) -> List[Tuple[str, str]]:
    """Old path prefix -> new one (longest first)."""
    pairs = [
        (f"/opt/{OLD.user}", f"/opt/{NEW.user}"),
        (str(dep.home), str(NEW_HOME)),
        (f"/var/lib/{OLD.user}", str(NEW_HOME)),
        (f"/run/{OLD.user}", f"/run/{NEW.user}"),
    ]
    seen, out = set(), []
    for old, new in sorted(pairs, key=lambda p: -len(p[0])):
        if old not in seen and old != new:
            seen.add(old)
            out.append((old, new))
    return out


def rewrite(text: str, pairs: Sequence[Tuple[str, str]]) -> str:
    for old, new in pairs:
        text = re.sub(re.escape(old) + r"(?=/|\s|$|\"|')", new, text)
    return text


def new_unit_text(text: str, dep: Deployment) -> str:
    """The old unit with the new account, runtime dir and paths. ``Group=``
    (the socket group the clients belong to) is kept."""
    text = rewrite(text, replacements(dep))
    return _UNIT_KEYS.sub(lambda m: f"{m.group(1)}={NEW.user}", text)


def new_unit_path(path: str) -> str:
    return path.replace(OLD.unit, NEW.unit)


def gather(
    dep: Deployment,
    runner: Runner,
    *,
    is_root: Optional[bool] = None,
    exists: Callable[[str], bool] = os.path.exists,
) -> Facts:
    import grp
    import pwd

    try:
        pwd.getpwnam(NEW.user)
        new_user = True
    except KeyError:
        new_user = False
    code, out = runner(["systemctl", "cat", "--no-pager", NEW.unit])
    supp = tuple(
        g.gr_name
        for g in grp.getgrall()
        if OLD.user in g.gr_mem and g.gr_name != dep.group
    )
    old_dirs = (f"/opt/{OLD.user}", str(dep.home))
    new_dirs = (f"/opt/{NEW.user}", str(NEW_HOME))
    refs = []
    candidates = [str(dep.config)]
    for entry in pwd.getpwall():
        candidates.append(os.path.join(entry.pw_dir, ".ssh", "authorized_keys"))
    for path in dict.fromkeys(candidates):
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if any(old in text for old, _ in replacements(dep)):
            refs.append((path, text))
    return Facts(
        dep=dep,
        is_root=os.geteuid() == 0 if is_root is None else is_root,
        new_user_exists=new_user,
        new_unit_exists=code == 0 and bool(out.strip()),
        supplementary_groups=supp,
        existing_dirs=tuple(d for d in dict.fromkeys(old_dirs) if exists(d)),
        taken_dirs=tuple(d for d in dict.fromkeys(new_dirs) if exists(d)),
        references=tuple(refs),
    )


def _write_file(path: str, text: str, like: Optional[str] = None) -> Callable[[], None]:
    def act() -> None:
        target = Path(path)
        mode, owner = 0o644, None
        if like is not None and os.path.exists(like):
            st = os.stat(like)
            mode, owner = stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.migrate")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, mode)
        if owner is not None:
            os.chown(tmp, *owner)
        os.replace(tmp, target)

    return act


def _rewrite_tree(root: str, pairs) -> Callable[[], None]:
    """Fix the paths a moved venv has inside its scripts (shebangs)."""

    def act() -> None:
        bindir = Path(root) / "bin"
        for path in sorted(bindir.glob("*")) if bindir.is_dir() else ():
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 1 << 20:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            new = rewrite(text, pairs)
            if new != text:
                _write_file(str(path), new, like=str(path))()

    return act


def build_plan(facts: Facts) -> Plan:
    dep = facts.dep
    plan = Plan()
    if not facts.is_root:
        plan.blockers.append(
            "run it as root (sudo scitex-security keeper migrate-names)"
        )
    if dep.unit != OLD.unit or not dep.unit_found:
        plan.blockers.append(
            f"{OLD.unit} is not installed on this host (found {dep.unit})"
        )
    if facts.new_user_exists:
        plan.blockers.append(f"an account {NEW.user} already exists")
    if facts.new_unit_exists:
        plan.blockers.append(f"{NEW.unit} already exists")
    for d in facts.taken_dirs:
        plan.blockers.append(f"{d} already exists")
    pairs = replacements(dep)
    moved = {d: rewrite(d, pairs) for d in facts.existing_dirs}
    new_venv = rewrite(str(dep.venv), pairs)
    s = plan.steps
    s.append(Step("write the rollback note", action=lambda: None))
    s.append(Step("stop the keeper", ["systemctl", "stop", OLD.unit]))
    s.append(
        Step(
            "stop the old account's gpg-agent",
            ["sudo", "-u", OLD.user, "-H", "gpgconf", "--kill", "all"],
            allow_fail=True,
        )
    )
    useradd = ["useradd", "--system", "--no-create-home", "--home-dir", str(NEW_HOME)]
    useradd += ["--shell", "/usr/sbin/nologin", "--gid", dep.group]
    if facts.supplementary_groups:
        useradd += ["--groups", ",".join(facts.supplementary_groups)]
    s.append(
        Step(
            f"create the account {NEW.user} (socket group {dep.group} kept)",
            useradd + [NEW.user],
        )
    )
    s.append(Step("lock its password", ["usermod", "--lock", NEW.user]))
    for old, new in moved.items():
        s.append(Step(f"move {old}", ["mv", "-T", old, new]))
        s.append(
            Step(
                f"give {new} to {NEW.user} (files of {OLD.user} only)",
                ["chown", "-R", f"--from={OLD.user}", NEW.user, new],
            )
        )
    s.append(
        Step(
            f"fix the paths inside {new_venv}/bin",
            action=_rewrite_tree(new_venv, pairs),
        )
    )
    for path, text in facts.references:
        new_path = rewrite(path, pairs)
        s.append(
            Step(
                f"keep {new_path}.pre-migrate",
                action=_write_file(new_path + ".pre-migrate", text, like=new_path),
            )
        )
        s.append(
            Step(
                f"rewrite the paths in {new_path}",
                action=_write_file(new_path, rewrite(text, pairs), like=new_path),
            )
        )
    files = dep.unit_info.files if dep.unit_info is not None else ()
    for path, text in files:
        target = new_unit_path(path)
        s.append(
            Step(
                f"write {target}", action=_write_file(target, new_unit_text(text, dep))
            )
        )
    s.append(
        Step(
            "disable the old unit (its file stays)",
            ["systemctl", "disable", OLD.unit],
            allow_fail=True,
        )
    )
    s.append(Step("reload systemd", ["systemctl", "daemon-reload"]))
    s.append(Step(f"start {NEW.unit}", ["systemctl", "enable", "--now", NEW.unit]))
    s.append(Step("verify it is active", ["systemctl", "is-active", NEW.unit]))
    plan.manual = [
        f"userdel {OLD.user}   # the account only; its files now belong to {NEW.user}",
        *(f"rm {p}" for p, _ in files),
        "systemctl daemon-reload",
        f"# optional: groupmod -n {NEW.user} {dep.group}   (same GID; clients stay members)",
    ]
    plan.rollback = [
        f"systemctl disable --now {NEW.unit}",
        *(f"rm {new_unit_path(p)}" for p, _ in files),
        *(f"chown -R --from={NEW.user} {OLD.user} {n}" for n in moved.values()),
        *(f"mv -T {n} {o}" for o, n in moved.items()),
        f"sed -i 's#{new_venv}#{dep.venv}#g' {dep.venv}/bin/*   # the venv's own paths",
        *(f"cp -pf {p}.pre-migrate {p}" for p, _ in facts.references),
        f"userdel {NEW.user}",
        "systemctl daemon-reload",
        f"systemctl enable --now {OLD.unit}",
    ]
    note = (
        "\n".join(
            [
                "# keeper migrate-names rollback, written "
                + time.strftime("%Y-%m-%d %H:%M:%S"),
                *plan.rollback,
            ]
        )
        + "\n"
    )
    s[0] = Step(
        f"write the rollback note {ROLLBACK_NOTE}",
        action=_write_file(str(ROLLBACK_NOTE), note),
    )
    return plan


def apply_plan(
    plan: Plan,
    runner: Runner,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Run every step in order; stop at the first failure (with the rollback)."""
    if plan.blockers:
        raise SecretError("refusing to migrate:", [f"  {b}" for b in plan.blockers])
    for i, step in enumerate(plan.steps, 1):
        say(f"{i:2}. {step.title}")
        if step.action is not None:
            step.action()
            continue
        code, out = runner(step.argv)
        if step.argv[:2] == ["systemctl", "is-active"]:
            for _ in range(10):
                if out.strip() == "active":
                    break
                sleep(1)
                code, out = runner(step.argv)
            code = 0 if out.strip() == "active" else 1
        if code != 0 and not step.allow_fail:
            raise SecretError(
                f"step {i} failed ({' '.join(step.argv)}); nothing after it was done.",
                [
                    "  to undo what was done, follow:",
                    *(f"    {r}" for r in plan.rollback),
                ],
            )


__all__ = [
    "Facts",
    "Plan",
    "Step",
    "apply_plan",
    "build_plan",
    "gather",
    "new_unit_text",
]

# EOF
