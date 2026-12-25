---
name: scitex-security
description: |
  [WHAT] GitHub security-alert utilities (Dependabot, secret scanning, code scanning), a bandit/shellcheck/pip-audit sweep, a look-alike (typosquat / IDN homograph) domain watch, secret redaction of agent tool output (gitleaks + exact env values), operator-run credential rotation for signed encrypted payloads, the GPG password store (`scitex-security secret encrypt|decrypt|list|list-recipients`), and a read-only host check (`scitex-security host check`).
  [WHEN] Asking whether a machine runs its repaired kernel, needs a restart or has security updates waiting, checking open security alerts on GitHub repos, sweeping a repo, watching for impersonation domains of a domain you own, masking secrets in text or agent hook output (`scitex-security redact`), or rotating a credential inside a signed payload (`scitex-security rotate-credential`).
  [HOW] `from scitex_security import check_github_alerts` or `scitex-security --help`.
primary_interface: python
interfaces:
  python: 2
  cli: 1
  mcp: 0
  skills: 2
  hook: 1
  http: 0
canonical-location: scitex-security/src/scitex_security/_skills/scitex-security/SKILL.md
tags: [scitex-security]
---

> **Interfaces:** Python ⭐⭐ · CLI ⭐ · MCP — · Skills ⭐⭐ · Hook ⭐ · HTTP —

# scitex-security

GitHub security-alert utilities. `check_github_alerts(repo=...)` returns the open Dependabot/CodeQL alerts as a structured list. Drop-in replacement for `gh api repos/{owner}/{repo}/dependabot/alerts` shell-outs in monitoring dashboards.

See README.md and the package's public `__init__.py` for the full
function list. This skill leaf exists so agents discover the package
exists and roughly what shape it has — refer to the source for
signatures.

## Sub-skills

### Core (01–09)
- [01_installation.md](01_installation.md) — install + import sanity check
- [02_quick-start.md](02_quick-start.md) — 30-second tour
- [03_python-api.md](03_python-api.md) — Python API surface
- [04_cli-reference.md](04_cli-reference.md) — CLI subcommands
- [05_domain-watch.md](05_domain-watch.md) — look-alike domain watch (typos, homoglyphs, TLD swaps; DNS/MX, CT, RDAP; alerts)
- [06_secret-redaction.md](06_secret-redaction.md) — `redact`: gitleaks + exact credential env values; Claude Code PostToolUse hook mode
- [07_credential-rotation.md](07_credential-rotation.md) — operator-run `rotate-credential` for signed encrypted payloads
- [08_credentials.md](08_credentials.md) — `credentials status/check` (audit), `add/approve/put/remove/rotate` (changes), `install-bundle` (finish after a failed host); `migrate-layout`
- [09_password-store.md](09_password-store.md) — `secret encrypt/decrypt/list/list-recipients`: GPG store to every host, byte-exact stdout contract
- [10_secret-grants.md](10_secret-grants.md) — just-in-time grants: restricted secrets, `secret request/grant-status/read-granted/revoke`, the keeper, approval channels, audit
- [11_secret-grant-keeper.md](11_secret-grant-keeper.md) — running the grant keeper: `serve-grants`, the `relay-grants --client` forced command, roles, the `mail` and `command` approval channels
- [12_agent-blind-use.md](12_agent-blind-use.md) — agent-blind use: use-only secrets with a use policy; `secret exec-http` / `serve-proxy` (key-injecting proxy) and `secret login-ssh` / `sign-ssh-key` (SSH CA certificates); approval text, keeper settings, audit
- [13_agent-blind-ssh.md](13_agent-blind-ssh.md) — agent-blind SSH: storing a CA (`ssh_cert`: principals, validity, force_command), target sshd setup, revocation list (`secret fetch-ssh-krl`)
- [14_grant-history.md](14_grant-history.md) — verified audit history export for operators
- [15_grant-wait.md](15_grant-wait.md) — waiting for an answer: `secret grant-wait`, `request --wait`, exit codes
- [16_secret-exec.md](16_secret-exec.md) — THE way to use a borrowed secret: `secret exec NAME -- CMD`, the GitHub recipe, fail-loud refusals, `keeper configure`
- [17_password-generator.md](17_password-generator.md) — `password make|show-rules` and `scitex_security.password`: random passwords from `secrets`, classes, limits, entropy
- [18_host-check.md](18_host-check.md) — `host check`: does this Ubuntu/Debian machine run its repaired kernel, is a restart due, which security updates wait

### Configuration (20–29)
- [20_env-vars.md](20_env-vars.md) — environment variables
