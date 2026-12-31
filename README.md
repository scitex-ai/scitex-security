# scitex-security

<p align="center">
  <a href="https://scitex.ai">
    <img src="docs/scitex-icon-navy-inverted.png" alt="SciTeX" width="80">
  </a>
</p>

<p align="center"><b>Security checks for the SciTeX ecosystem: GitHub alerts (Dependabot, secret scanning, code scanning), a bandit / shellcheck / pip-audit sweep, and a look-alike domain watch.</b></p>

<p align="center">
  <a href="https://scitex-security.readthedocs.io/">Full Documentation</a> · <code>uv pip install scitex-security[all]</code>
</p>

<!-- scitex-badges:start -->
<p align="center">
  <a href="https://pypi.org/project/scitex-security/"><img src="https://img.shields.io/pypi/v/scitex-security.svg" alt="PyPI"></a>
  <a href="https://pypi.org/project/scitex-security/"><img src="https://img.shields.io/pypi/pyversions/scitex-security.svg" alt="Python"></a>
  <a href="https://github.com/ywatanabe1989/scitex-security/actions/workflows/test.yml"><img src="https://github.com/ywatanabe1989/scitex-security/actions/workflows/test.yml/badge.svg" alt="Tests"></a>
  <a href="https://codecov.io/gh/ywatanabe1989/scitex-security"><img src="https://codecov.io/gh/ywatanabe1989/scitex-security/graph/badge.svg" alt="Coverage"></a>
  <a href="https://scitex-security.readthedocs.io/en/latest/"><img src="https://readthedocs.org/projects/scitex-security/badge/?version=latest" alt="Docs"></a>
  <a href="https://www.gnu.org/licenses/agpl-3.0"><img src="https://img.shields.io/badge/license-AGPL_v3-blue.svg" alt="License: AGPL v3"></a>
</p>
<!-- scitex-badges:end -->

---

## Installation

```bash
pip install scitex-security
```

## Architecture

```
src/scitex_security/
├── __init__.py     # public re-exports
├── github.py       # GitHub alert collection (Dependabot / secret / code scanning)
├── cli.py          # `scitex-security check` / `show-latest`
├── __main__.py     # python -m scitex_security
└── _skills.py      # bundled agent skills

Runtime flow:
  scitex-security check <owner/repo>
        │
        ▼
  github.check_github_alerts()
        │ subprocess
        ▼
  gh api repos/<owner>/<repo>/{dependabot,secret-scanning,code-scanning}/alerts
        │
        ▼
  format_alerts_report() → save_alerts_to_file(.scitex/security/runtime/)
```

`scitex-security` shells out to `gh` (GitHub CLI) and never touches
your tokens directly — `GH_TOKEN` / `GITHUB_TOKEN` are read by the
`gh` subprocess from the environment, not from this package.

## 2 Interfaces

<details open>
<summary><strong>Python API (primary)</strong></summary>

<br>

```python
from scitex_security import (
    check_github_alerts,
    save_alerts_to_file,
    format_alerts_report,
    GitHubSecurityError,
)

alerts = check_github_alerts(repo="ywatanabe1989/myrepo")
print(format_alerts_report(alerts))
save_alerts_to_file(alerts, output_dir=".scitex/security/runtime")
```

</details>

<details>
<summary><strong>CLI</strong></summary>

<br>

```bash
scitex-security check ywatanabe1989/myrepo
scitex-security show-latest --security-dir ~/.scitex/security/runtime
```

</details>

## Look-alike domain watch

Finds registered typo / homograph (e.g. Cyrillic `с` for Latin `c`) /
TLD-swap / affix look-alikes of a domain you own, with their MX records
(can they send mail as you?), Certificate Transparency certificates and
RDAP registration dates. Remembers what it saw and alerts only on new
registrations, new MX records and new certificates.

```bash
scitex-security domains list-candidates example.org          # offline: what would be checked
scitex-security domains watch example.org example.net   # table of registered look-alikes
scitex-security domains watch example.org --notify      # + mail new events (pip install 'scitex-security[notify]')
```

```python
from scitex_security.domains import watch_domains

result = watch_domains(["example.org"])
for report in result["reports"]:
    print(report.domain, [(h["risk"], h["name"], h["mx"]) for h in report.hits])
```

Daily systemd user units: [`examples/systemd/`](examples/systemd/).

## Host check

Is this Ubuntu or Debian machine running its repaired kernel, or is it only
installed? Which security updates wait, and since when is a restart due? Reads
only: no root, no network.

```bash
scitex-security host check   # exit 0 good, 1 something to do, 2 could not be determined
```

See the `18_host-check` skill for what it covers and what not.

## Password store

By default, the store encrypts each entry to every configured recipient
host's public key. To enter a password in a private terminal, replace
`service.gpg` with the entry you want to create or update.

```bash
scitex-security secret encrypt -t service.gpg
```

Wait for `input hidden`, type the password, and press Enter. A successful
command with `round-trip verified` means this host decrypted the stored
entry and checked it against your input. If you see `COULD-NOT-ROUND-TRIP`,
the entry was stored without that check. Verify it on a recipient host
before relying on it.

For scripts, decryption writes the exact secret bytes to standard output
by default. Diagnostics go to standard error.

```bash
printf '%s' "$X" | scitex-security secret encrypt -t service.gpg   # or -f FILE (chmod 600)
PW="$(scitex-security secret decrypt -t service.gpg)"
scitex-security secret decrypt -t service -o ~/.private/service.secret  # fresh 0600 file
scitex-security secret list [PATTERN] [-a]
scitex-security secret list-recipients
```

Store: `$PW_DIR` (exclusive) or `~/.pw`; recipients:
`$PW_REPO/src/.gnupg.d/<host>/fingerprint`. See the `09_password-store` skill.

### Just-in-time grants

> **Deployment note.** Agent-blind use is a trust boundary only when the keeper runs as a different uid than agents and agents cannot sudo/docker to it (e.g. a separate host); on a shared-uid host it prevents accidental exposure only.

A restricted secret is encrypted only to a keeper's key, not to the host
keys. An agent asks for it with a reason and a duration, the operator
approves by a verified reply carrying a one-time code, and the keeper
releases it to that caller until the grant expires. Every step is audited.

```bash
printf '%s' "$X" | scitex-security secret encrypt --restricted -t dns-admin.gpg
scitex-security secret request dns-admin --reason "rotate the MX record" --ttl 30m
scitex-security secret grant-status
scitex-security secret read-granted dns-admin | consumer --token-stdin
scitex-security secret revoke dns-admin
```

The keeper is `scitex-security secret serve-grants`, run as a dedicated
account ([`examples/systemd/`](examples/systemd/)). Without it the caller is
its own keeper, which records and expires grants but is not a barrier. See
the `10_secret-grants` skill for limits, approval channels and what this
does not protect against.

## Demo

```mermaid
flowchart LR
    user["scitex-security check\nywatanabe1989/myrepo"] --> api["check_github_alerts()"]
    env["GH_TOKEN /\nGITHUB_TOKEN"] -.-> gh["gh CLI subprocess"]
    api --> gh
    gh --> dep["Dependabot alerts"]
    gh --> sec["secret-scanning alerts"]
    gh --> code["code-scanning alerts"]
    dep --> report["format_alerts_report()"]
    sec --> report
    code --> report
    report --> stdout[("terminal report")]
    report --> save["save_alerts_to_file()"]
    save --> json[(".scitex/security/runtime/<ts>.txt")]
```

## Quick Start

See the Python API block above for the minimal end-to-end example.

## Environment Variables

| Variable | Purpose | Default |
|----------|---------|---------|
| `SCITEX_SECURITY_CONFIG` | Path to a YAML config file (overrides `~/.scitex/security/config.yaml`). | unset |
| `SCITEX_SECURITY_DIR` | Override the alerts output directory (overrides project/user scope). | unset (uses `<project>/.scitex/security/runtime/` or `~/.scitex/security/runtime/`) |
| `SCITEX_DIR` | Relocate the user-scope root (e.g. `/mnt/fast-ssd/scitex`). | `~/.scitex` |
| `GH_TOKEN` / `GITHUB_TOKEN` | Auth token used by the underlying `gh` CLI subprocess. | unset |

Config precedence: explicit path → `$SCITEX_SECURITY_CONFIG` → `~/.scitex/security/config.yaml` → built-in defaults.
Alert output precedence: `--output-dir` / `--security-dir` → `$SCITEX_SECURITY_DIR` → project scope → user scope (respects `$SCITEX_DIR`).

## Status

Standalone fork of `scitex.security`. Runtime deps: click, dnspython,
scitex-logging (+ `gh` CLI; scitex-notification for `[notify]`). Umbrella `scitex.security` import path is
preserved via a `sys.modules`-alias bridge.

## Part of SciTeX

`scitex-security` is part of [**SciTeX**](https://scitex.ai). Install via
the umbrella with `pip install scitex[security]` to use as
`scitex.security` (Python) or `scitex security ...` (CLI).

>Four Freedoms for Scientific Research
>
>0. The freedom to **run** your research anywhere — your machine, your terms.
>1. The freedom to **study** how every step works — from raw data to final manuscript.
>2. The freedom to **redistribute** your workflows, not just your papers.
>3. The freedom to **modify** any module and share improvements with the community.
>
>AGPL-3.0 — because we believe research infrastructure deserves the same freedoms as the software it runs on.

## License

AGPL-3.0-only (see [LICENSE](./LICENSE)).

---

<p align="center">
  <a href="https://scitex.ai" target="_blank"><img src="docs/scitex-icon-navy-inverted.png" alt="SciTeX" width="40"/></a>
</p>
