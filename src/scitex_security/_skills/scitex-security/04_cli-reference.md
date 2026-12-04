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
| `scitex-security domains list-candidates <domain>` | List generated look-alike names (offline) |
| `scitex-security domains watch <domain>...` | Probe look-alikes; report; exit 1 on new events |
| `scitex-security domains watch <domain>... --notify` | Also mail new events (scitex-notification `ops` profile) |
| `scitex-security redact SOURCE` | Mask secrets in a file or `-` (stdin) (gitleaks + exact credential env values) |
| `scitex-security redact - --hook claude-post-tool-use` | Claude Code PostToolUse hook: emit `updatedToolOutput` |
| `scitex-security rotate-credential PAYLOAD VARS [--dry-run]` | Operator-run rotation inside a signed encrypted payload |
| `scitex-security secret encrypt -t NAME.gpg [-f FILE]` | Store a secret (stdin / 0600 file / hidden prompt) for every recipient host |
| `scitex-security secret decrypt -t TARGET [-y] [-o FILE \| --force-tty]` | Print the secret byte-exact (stdout) or write a fresh 0600 file |
| `scitex-security secret list [PATTERN] [-a]` | List store targets (stderr) |
| `scitex-security secret list-recipients` | Recipient hosts and fingerprints |
| `scitex-security list-python-apis` | List public Python API surface |
| `scitex-security skills list` | List bundled agent skill files |
| `scitex-security skills install` | Install skills into `~/.scitex/dev/skills/` |

### Universal flags

`--json` (emits structured JSON), `--help-recursive` (show all subcommand help).
