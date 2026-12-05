---
description: |
  [TOPIC] Credentials: audit (status, check) and rotation (approve, rotate)
  [DETAILS] `scitex-security credentials`: status = store vs signed manifest vs committed copy by hash; check = login-only test (IMAP LOGIN/LOGOUT, SMTP AUTH/QUIT) printing OK/AUTH-FAIL; approve = sign a hash replacement for an already-encrypted payload and install it fleet-wide; rotate = type a new value for a shell payload; migrate-layout = plan for $SCITEX_SECURITY_HOME/{store,runtime}.
tags: [scitex-security-credentials]
---

# Credentials: audit and rotation

A signed, encrypted credential store: ciphertext files (`*.gpg`) per
machine, and a root-owned trust directory holding a manifest that maps
each payload name to its approved ciphertext SHA-256, signed by a pinned
issuer key. A root-owned verifier releases a value only for an approved
ciphertext. These commands audit that store and change it safely.

| Command | What it does | Changes anything? |
|---|---|---|
| `credentials status [NAMES] [--hosts] [--json]` | store copy vs installed manifest vs committed copy, by hash | no |
| `credentials check PAYLOAD [--protocol imap\|smtp\|both] [--value-stdin]` | log in and out with the stored value: `OK` / `AUTH-FAIL` | no (nothing sent) |
| `credentials approve PAYLOAD --ciphertext F --sha256 H [--dry-run] [--yes]` | approve an already-encrypted value fleet-wide | trust manifest on every host |
| `credentials add PAYLOAD --ciphertext F --sha256 H [--kind K] [--dry-run]` | add a NEW already-encrypted payload: one new entry + generation bump; typed `install` always (no `--yes`); controller only | trust manifest on every host |
| `credentials put PAYLOAD --value-stdin [--dry-run] [--yes]` | encrypt a new value from stdin to the fleet and approve it | trust manifest on every host |
| `credentials remove PAYLOAD... [--dry-run] [--yes]` | drop entries from the signed manifest (provider accounts untouched) | trust manifest on every host |
| `credentials rotate PAYLOAD VARS [--dry-run]` | type a new value for a shell payload (`rotate-credential`) | payload + manifest + dotfiles PR |
| `credentials tidy-history [--dry-run]` | move legacy `*.prev-*` trust backups into `history/legacy-<tag>/` on every host, then re-verify | trust dir layout only |
| `credentials migrate-layout --dry-run` | plan the move to `$SCITEX_SECURITY_HOME/{store,runtime}` | no |

## Audit

```bash
scitex-security credentials status --hosts          # every payload, every host; exit 1 on MISMATCH/missing
scitex-security credentials check agent@example.org.gpg
#   imap agent@example.org@mail.example.org: OK
#   smtp agent@example.org@mail.example.org: OK
```

`check` takes the value from the verifier (approved ciphertext only), so a
`VERIFY-FAIL` means the store copy is not the approved one (run `status`).
IMAP: implicit TLS, `LOGIN`, `LOGOUT`. SMTP: `STARTTLS` (or TLS on 465),
`AUTH`, `QUIT`; no `MAIL FROM`. Output never contains the value or the
server's text. Exit: 0 OK, 1 AUTH-FAIL, 2 error.

## Approve (value already encrypted)

Use when a new value is already encrypted to the fleet (for example a
mailbox password changed at the provider and re-encrypted on one host).
On the controller (the host with the issuer key):

```bash
scitex-security credentials approve owner@example.org.gpg \
    --ciphertext /path/to/owner@example.org.gpg --sha256 <64 hex> --dry-run
scitex-security credentials approve owner@example.org.gpg \
    --ciphertext /path/to/owner@example.org.gpg --sha256 <64 hex>      # type: install
```

Before signing it checks: the pinned hash; the recipients equal the
reference payload's; a clean decrypt to one line (plaintext discarded);
the entry's kind is approvable (default `email_value`; never
`shell_config`); the candidate differs from the installed manifest only in
that hash plus a new `generation`. Each host re-checks the same rule,
backs up its manifest into `history/<previous generation>/`, installs, and rolls back if the reference payload
stops verifying. Decisions (typed `install` or `--yes`) go to a 0600 log
with names and hashes only. Then commit the ciphertext in a PR.

## Configuration

Section `rotate_credential` of the config chain (`--config`,
`$SCITEX_SECURITY_CONFIG`, `<project>/.scitex/security/config.yaml`,
`$SCITEX_SECURITY_HOME/config.yaml`): `controller`, `hosts`,
`issuer_fingerprint`, `github.dotfiles_repo` (required), plus
`reference_payload` (required for approve), `approvable_kinds`,
`decision_log`, `payload_dir`, `trust_dir`, `verifier`. Section
`credentials_check`: `imap_host`, `imap_port`, `smtp_host`, `smtp_port`.

## Layout

One user-side root, `$SCITEX_SECURITY_HOME` (else `$SCITEX_DIR/security`,
else `~/.scitex/security`), holding `config.yaml`, `store/` (ciphertext,
per machine, not committed) and `runtime/` (logs, receipts). The trust
anchor stays root-owned under `/etc` and `/opt`; `<root>/trust` is a
symlink to it for searchability (created by the installer, shown by
`status`). `migrate-layout --dry-run`
maps the current locations onto it and moves nothing.
