---
description: |
  [TOPIC] CLI Reference
  [DETAILS] scitex-security CLI subcommands — noun-verb structure with universal flags.
tags: [scitex-security-cli-reference]
---

# CLI Reference

```bash
scitex-security --help
```

| Command | Purpose |
|---|---|
| `scitex-security check <repo>` | Check Dependabot / CodeQL / secret-scanning alerts |
| `scitex-security check <repo> --save` | Save report to `~/.scitex/security/runtime/` |
| `scitex-security show-latest` | Print most recent saved report |
| `scitex-security host check [--json]` | This Ubuntu/Debian machine, read only: repaired kernel running or only installed, restart due, security updates waiting; exit 0 good, 1 something to do, 2 not determined |
| `scitex-security domains list-candidates <domain>` | List generated look-alike names (offline) |
| `scitex-security domains watch <domain>...` | Probe look-alikes; report; exit 1 on new events |
| `scitex-security domains watch <domain>... --notify` | Also mail new events (scitex-notification `ops` profile) |
| `scitex-security redact SOURCE` | Mask secrets in a file or `-` (stdin) (gitleaks + exact credential env values) |
| `scitex-security redact - --hook claude-post-tool-use` | Claude Code PostToolUse hook: emit `updatedToolOutput` |
| `scitex-security rotate-credential PAYLOAD VARS [--dry-run]` | Operator-run rotation inside a signed encrypted payload |
| `scitex-security credentials status [NAMES] [--hosts] [--json]` | Store copy vs signed manifest vs committed copy, by hash |
| `scitex-security credentials check PAYLOAD [--protocol imap\|smtp\|both] [--value-stdin]` | Login-only test of a stored mailbox credential |
| `scitex-security credentials add PAYLOAD --ciphertext F --sha256 H [--kind K] [--dry-run]` | Add a NEW encrypted payload to the signed manifest (`install` typed on a terminal, always) |
| `scitex-security credentials approve PAYLOAD --ciphertext F --sha256 H [--dry-run] [--yes]` | Approve a new ciphertext of an existing payload fleet-wide |
| `scitex-security credentials put PAYLOAD --value-stdin [--dry-run] [--yes]` | Encrypt a new value from stdin and approve it |
| `scitex-security credentials remove PAYLOAD... [--dry-run] [--yes]` | Drop entries from the signed manifest |
| `scitex-security credentials install-bundle DIR [--dry-run] [--yes]` | Send a kept signed bundle to the hosts that miss it |
| `scitex-security credentials rotate PAYLOAD VARS [--dry-run]` | Same as `rotate-credential` |
| `scitex-security credentials tidy-history [--dry-run]` | Move legacy trust backups into `history/` on every host |
| `scitex-security credentials migrate-layout --dry-run [--json]` | Plan the move to `$SCITEX_SECURITY_HOME/{store,runtime}` |
| `scitex-security secret encrypt -t NAME.gpg [-f FILE]` | Store a secret (stdin / 0600 file / hidden prompt) for every recipient host |
| `scitex-security secret decrypt -t TARGET [-y] [-o FILE \| --force-tty]` | Print the secret byte-exact (stdout) or write a fresh 0600 file |
| `scitex-security secret list [PATTERN] [-a]` | List store targets (stderr) |
| `scitex-security secret list-recipients` | Recipient hosts and fingerprints |
| `scitex-security password make [--length N] [--count N] [--classes C,..] [--symbols S] [--json]` | Random passwords (`secrets`), one per line; entropy on stderr |
| `scitex-security password show-rules [--json]` | Generation rules: classes, defaults, limits |
| `scitex-security secret encrypt --restricted -t NAME.gpg [--replace]` | Store a restricted secret (keeper key only; no host key) |
| `scitex-security secret request NAME --reason TEXT [--ttl 30m]` | Ask the operator for a restricted secret; stdout is the grant id |
| `scitex-security secret grant-status [--all] [--everyone] [--json]` | Grants and the time left (reads the operator's answers first) |
| `scitex-security secret read-granted NAME` | Print the secret byte-exact while the caller's grant is approved |
| `scitex-security secret revoke [GRANT\|NAME] [--all --yes] [--dry-run]` | Close live grants now |
| `scitex-security secret retire NAME` | Close a restricted secret's grants and set its ciphertext aside |
| `scitex-security secret serve-grants --socket PATH [--allow-uid N] [--dry-run]` | Run the grant keeper (as a dedicated account) |
| `scitex-security secret enroll-totp [--confirm CODE] [--replace] [--dry-run]` | Enrol the operator's authenticator app on the keeper (QR code on the terminal, once) |
| `scitex-security secret encrypt --restricted -t NAME.gpg --policy FILE` | Store a restricted secret with its use policy (use only by default) |
| `scitex-security secret exec-http NAME METHOD PATH [-H ...] [--data-file F]` | One HTTP request; the keeper adds the credential (body on stdout) |
| `scitex-security secret serve-proxy NAME [--tcp]` | Local endpoint forwarding through the keeper: a Unix socket answering only your user (or loopback TCP with a key header) |
| `scitex-security secret login-ssh NAME -- [ssh args]` | ssh with a throwaway key and a short-lived certificate from the keeper |
| `scitex-security secret sign-ssh-key NAME KEY.pub` | Print a short-lived certificate for your own public key |
| `scitex-security secret relay-grants --socket PATH` | SSH forced command: carry one request line to the keeper's socket |
| `scitex-security keeper status [--json]` | On the keeper host: service, account, venv, config, store, secrets, allow, live grants |
| `scitex-security keeper list [--json]` | Stored restricted secrets: name, date, size, 貸出可/不可 (never contents) |
| `scitex-security keeper add NAME [--replace] [--dry-run] [--yes]` | Store a restricted secret (hidden prompt or stdin); warns if not lendable; `--replace` asks first unless `--yes` |
| `scitex-security keeper list-grants [--json]` | Every grant of every caller, as a table |
| `scitex-security keeper allow [PATTERN] [--remove PATTERN]` | Show allow/deny, or edit `secret_grants.allow` (restarts the keeper as root) |
| `scitex-security keeper login-guide --install \| --print` | The five commands above, shown at every login (`/etc/profile.d`) |
| `scitex-security keeper migrate-names [--dry-run \| --apply]` | Rename account `scitex-grants` to `scitex-security` (unit `scitex-security-keeper`) |
| `scitex-security list-python-apis` | List public Python API surface |
| `scitex-security skills list` | List bundled agent skill files |
| `scitex-security skills install` | Install skills into `~/.scitex/dev/skills/` |

### Universal flags

`--json` (emits structured JSON), `--help-recursive` (show all subcommand help).
