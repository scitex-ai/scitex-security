"""Tests for the generated per-host installer (rendering only; nothing is installed)."""

import subprocess
import sys

import pytest

from scitex_security._rotate._install import (
    readiness_probe,
    render_installer,
    render_tidy,
    shell_path,
)
from scitex_security._rotate._settings import settings_from_mapping

FPR = "0123456789ABCDEF0123456789ABCDEF01234567"
OLD = "bash-config-" + "0" * 24 + ".gpg"
NEW = "bash-config-" + "a" * 24 + ".gpg"


def _cfg(**overrides):
    section = {
        "controller": "ctl",
        "hosts": ["ctl"],
        "issuer_fingerprint": FPR,
        "github": {"dotfiles_repo": "owner/.dotfiles"},
    }
    section.update(overrides)
    return settings_from_mapping(section)


def _render(cfg=None):
    return render_installer(cfg or _cfg(), NEW, OLD, "1" * 64, "2" * 64)


def test_shell_path_expands_home_on_the_host():
    # Arrange
    path = "~/.pw"
    # Act
    word = shell_path(path)
    # Assert
    assert word == '"$HOME"/.pw'


def test_shell_path_quotes_spaces():
    # Arrange
    path = "/srv/with space"
    # Act
    word = shell_path(path)
    # Assert
    assert word == "'/srv/with space'"


def test_installer_leaves_no_placeholder():
    # Arrange
    cfg = _cfg()
    # Act
    script = _render(cfg)
    # Assert
    assert "__" not in script.replace("__FUNCS__", "")


def test_installer_pins_configured_fingerprint():
    # Arrange
    cfg = _cfg()
    # Act
    script = _render(cfg)
    # Assert
    assert f"FPR={FPR}\n" in script


def test_installer_uses_configured_trust_dir():
    # Arrange
    cfg = _cfg(trust_dir="/etc/other-trust")
    # Act
    script = _render(cfg)
    # Assert
    assert "T=/etc/other-trust;" in script


def test_installer_is_valid_bash():
    # Arrange
    script = _render()
    # Act
    proc = subprocess.run(["bash", "-n"], input=script.encode(), capture_output=True)
    # Assert
    assert proc.returncode == 0


def test_readiness_probe_reports_missing_trust_dir_locally(tmp_path):
    # Arrange
    cfg = _cfg(trust_dir=str(tmp_path / "absent"), verifier=str(tmp_path / "absent.py"))
    # Act
    out = subprocess.run(
        ["bash", "-c", readiness_probe(cfg)], capture_output=True, text=True
    ).stdout
    # Assert
    assert out.strip() == "SCITEX_TRUST_MISSING"


def test_readiness_probe_reports_ready_when_trust_dir_and_verifier_exist(tmp_path):
    # Arrange
    (tmp_path / "trust").mkdir()
    (tmp_path / "verifier.py").write_text("")
    cfg = _cfg(
        trust_dir=str(tmp_path / "trust"), verifier=str(tmp_path / "verifier.py")
    )
    # Act
    out = subprocess.run(
        ["bash", "-c", readiness_probe(cfg)], capture_output=True, text=True
    ).stdout
    # Assert
    assert out.strip() == "SCITEX_TRUST_READY"


# --- trust history (0.4.2) ---------------------------------------------------

FPR_H = "0123456789ABCDEF0123456789ABCDEF01234567"


def _cfg_h(tmp_path):
    trust, store = tmp_path / "trust", tmp_path / "store"
    trust.mkdir()
    store.mkdir()
    verifier = tmp_path / "verifier.py"
    verifier.write_text(
        "import sys\nsys.exit(0)\n"
    )  # a real script standing in for the root verifier
    (store / "ref@example.org.gpg").write_bytes(b"x")
    return settings_from_mapping(
        {
            "controller": "ctl",
            "hosts": ["ctl"],
            "issuer_fingerprint": FPR_H,
            "github": {"dotfiles_repo": "owner/dotfiles"},
            "trust_dir": str(trust),
            "payload_dir": str(store),
            "verifier": str(verifier),
            "reference_payload": "ref@example.org.gpg",
            "python": sys.executable,
        }
    )


@pytest.mark.parametrize("dry_run", [True, False], ids=["dry-run", "apply"])
def test_tidy_script_is_valid_bash(tmp_path, dry_run):
    # Arrange
    script = tmp_path / "tidy.sh"
    script.write_text(render_tidy(_cfg_h(tmp_path), "ref@example.org.gpg", dry_run))
    # Act
    result = subprocess.run(["bash", "-n", str(script)], capture_output=True)
    # Assert
    assert result.returncode == 0


def test_tidy_script_has_no_unfilled_placeholders(tmp_path):
    # Arrange
    script = render_tidy(_cfg_h(tmp_path), "ref@example.org.gpg", True)
    # Act
    leftovers = [
        w
        for w in (
            "__TRUST__",
            "__VERIFIER__",
            "__PW__",
            "__REF__",
            "__DRY__",
            "__TIDY__",
        )
        if w in script
    ]
    # Assert
    assert leftovers == []


def test_tidy_dry_run_lists_legacy_backups_and_moves_nothing(tmp_path):
    # Arrange
    cfg = _cfg_h(tmp_path)
    legacy = tmp_path / "trust" / "manifest.json.prev-cf"
    legacy.write_text("{}")
    # Act
    proc = subprocess.run(
        ["bash", "-s"],
        input=render_tidy(cfg, "ref@example.org.gpg", True).encode(),
        capture_output=True,
    )
    # Assert
    out = proc.stdout.decode()
    assert ("would move manifest.json.prev-cf" in out, legacy.exists()) == (True, True)


def test_tidy_dry_run_reports_pass_when_the_reference_verifies(tmp_path):
    # Arrange
    cfg = _cfg_h(tmp_path)
    # Act
    proc = subprocess.run(
        ["bash", "-s"],
        input=render_tidy(cfg, "ref@example.org.gpg", True).encode(),
        capture_output=True,
    )
    # Assert
    assert "RESULT PASS reference_rc=0" in proc.stdout.decode()


def test_installer_backs_up_into_history_not_var_backups(tmp_path):
    # Arrange
    cfg = _cfg_h(tmp_path)
    # Act
    script = render_installer(
        cfg,
        "a@example.org.gpg",
        "a@example.org.gpg",
        "1" * 64,
        "2" * 64,
        mode="replace",
        reference="ref@example.org.gpg",
    )
    # Assert
    assert ('B="$T/history/$OLDGEN"' in script, "/var/backups" in script) == (
        True,
        False,
    )


def test_installer_tidies_legacy_backups(tmp_path):
    # Arrange
    cfg = _cfg_h(tmp_path)
    # Act
    script = render_installer(
        cfg,
        "a@example.org.gpg",
        "a@example.org.gpg",
        "1" * 64,
        "2" * 64,
        mode="replace",
        reference="ref@example.org.gpg",
    )
    # Assert
    assert ".prev-*" in script and "__TIDY__" not in script
