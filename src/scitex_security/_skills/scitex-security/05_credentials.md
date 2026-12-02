---
description: |
  [TOPIC] Local password-store credentials
  [DETAILS] Encrypt/decrypt/list GPG-backed secrets. Correct usage, env vars, and the no-MCP rule.
tags: [scitex-security-credentials]
---

# Credentials (local password store)

GPG-backed `encrypt` / `decrypt` / `list` for the local password store.
Canonical home of the logic previously carried as `encrypt.sh` / `decrypt.sh`.

## Correct use

```bash
printf '%s' 'SECRET' | scitex-security credentials encrypt -t name.gpg
scitex-security credentials encrypt -t name.gpg -f secret.txt
scitex-security credentials encrypt -t name.gpg        # hidden prompt
scitex-security credentials encrypt -t name.gpg -y < update.txt   # overwrite
scitex-security credentials decrypt -t name.gpg        # exact bytes to stdout
PW=$(scitex-security credentials decrypt -t name.gpg)
scitex-security credentials list
scitex-security credentials encrypt -t name.gpg --json  # result summary as JSON
```

Rules:

- There is never a `--password` / `--secret` flag. Argv is visible via
  `ps` and lands in shell history and audit logs.
- `decrypt` stdout IS the secret: exact bytes, no added newline, no
  `--json`. Diagnostics go to stderr; failures exit non-zero.
- Targets are bare filenames (`name.gpg`); `../` and absolute paths are
  refused. Overwriting an existing target needs `-y/--yes`.
- A `-f` source file is locked to mode 600 automatically.

## Environment

| Variable | Purpose | Default |
|---|---|---|
| `SCITEX_SECURITY_CREDENTIALS_DIR` | Store directory (explicit override) | `$SCITEX_DIR/security/credentials` |
| `PW_DIR` | Deprecated alias of the above; warns | — |
| `SCITEX_RECIPIENTS_DIR` | Recipient keys (`<host>/{fingerprint,public.asc}`) | `$SCITEX_DIR/security/recipients` |
| `PW_GPG` | gpg binary path | first `gpg` on `PATH` |

## Supplying credentials to other packages

Other packages never read `~/.scitex/security/`. They expose a plugin
port and the deployment fills it with this CLI. For a scitex-notification
email profile:

```bash
export SCITEX_NOTIFICATION_PROFILE_OPS_PASSWORD_COMMAND='scitex-security credentials decrypt -t smtp-ops.gpg'
```

## Python API

```python
from scitex_security import encrypt_secret, decrypt_secret, list_targets

encrypt_secret(b"secret-bytes", "name.gpg")   # {"target", "recipients", "round_trip"}
decrypt_secret("name.gpg")                    # b"secret-bytes", exact
list_targets()                                # ["name.gpg", ...]
```

`encrypt_secret(..., overwrite=True)` replaces an existing target.

## No MCP tool — deliberate

There is no `credentials_decrypt` MCP tool and there must not be one: a
model-facing read-secret endpoint is a secret-exfiltration surface.
Local CLI and Python API only.
