---
description: |
  [TOPIC] Environment variables
  [DETAILS] Environment variables that control scitex-security behaviour.
tags: [scitex-security-env-vars]
---

# Environment Variables

| Variable | Purpose | Default |
|---|---|---|
| `SCITEX_SECURITY_CONFIG` | Path to YAML config (overrides `~/.scitex/security/config.yaml`). | unset |
| `SCITEX_SECURITY_DIR` | Override the alerts output directory. | unset (uses `<project>/.scitex/security/runtime/` or `~/.scitex/security/runtime/`) |
| `SCITEX_DIR` | Relocate the entire user-scope tree. | `~/.scitex` |
| `GH_TOKEN` / `GITHUB_TOKEN` | Auth token for the `gh` CLI subprocess. | unset |
| `SCITEX_SECURITY_CREDENTIALS_DIR` | Password-store directory for `credentials` (explicit override). | `$SCITEX_DIR/security/credentials` |
| `SCITEX_RECIPIENTS_DIR` | Recipient keys (`<host>/{fingerprint,public.asc}`). | `$SCITEX_DIR/security/recipients` |
| `PW_DIR` | Deprecated alias of `SCITEX_SECURITY_CREDENTIALS_DIR`; warns. | — |
| `PW_GPG` | gpg binary path. | first `gpg` on `PATH` |

See `01_ecosystem/04_environment-variables.md` and `01_ecosystem/06_local-state-directories.md` for conventions.
