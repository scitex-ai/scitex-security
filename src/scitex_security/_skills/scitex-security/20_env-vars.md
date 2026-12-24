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
| *credential-named vars* (`*TOKEN*`, `*SECRET*`, `*API_KEY*`, `*PASSWORD*`, …) | Their live values are masked by `scitex-security redact` (read only, never printed). | — |
| `GH_TOKEN` / `GITHUB_TOKEN` | Auth token for the `gh` CLI subprocess. | unset |
| `PW_DIR` | `secret`: the password store, EXCLUSIVE (no fallback when set). | `~/.pw`, then fallback stores |
| `PW_REPO` | `secret`: checkout holding `src/.gnupg.d/<host>/{fingerprint,public.asc}`. | `~/.dotfiles`, then fallback repos |
| `PW_GPG` | `secret`: gpg binary. | first of `gpg`, Homebrew/MacPorts/`/usr/bin` paths |
| `SCITEX_SECURITY_SECRET_FALLBACK_STORES` | `secret`: extra stores after `~/.pw` (`os.pathsep`-separated); else config `secret.fallback_stores`. | unset |
| `SCITEX_SECURITY_SECRET_FALLBACK_REPOS` | `secret`: extra recipient repos after `~/.dotfiles`; else config `secret.fallback_repos`. | unset |
| `GNUPGHOME` | `secret`: keyring used for gpg. | `~/.gnupg` |
| `SCITEX_SECURITY_GRANTS_SOCKET` | grants: the keeper's Unix socket; unset means the caller is its own keeper. Else config `secret_grants.socket`. | unset |
| `SCITEX_SECURITY_GRANTS_RELAY` | grants: command that reaches a keeper on another host (shell words, e.g. `ssh -T grants-client@host`). Else config `secret_grants.relay`. | unset |
| `SCITEX_SECURITY_GRANTS_DIR` | grants: state directory (grants, audit log). | `~/.scitex/security/grants` |
| `SCITEX_SECURITY_RESTRICTED_STORE` | grants: restricted ciphertexts. | `~/.scitex/security/restricted/store` |
| `SCITEX_SECURITY_RESTRICTED_RECIPIENTS` | grants: the keeper's public keys (`<name>/{fingerprint,public.asc}`). | `~/.scitex/security/restricted/recipients` |
| `SCITEX_SECURITY_AGENT_ID` | grants: who is asking (then `SCITEX_CARDS_AGENT_ID`, then the login name). | unset |

See `01_ecosystem/04_environment-variables.md` and `01_ecosystem/06_local-state-directories.md` for conventions.
