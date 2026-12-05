---
description: |
  [TOPIC] Just-in-time secret grants (`secret request / grant-status / read-granted / revoke`)
  [DETAILS] A restricted secret class that no host key can decrypt, released by a keeper only while an operator-approved, time-limited grant exists for the calling agent. Covers `secret encrypt --restricted`, the grant life cycle, the keeper service (`secret serve-grants`), approval channels (the `command` channel and plug-ins), limits, the audit log, configuration, and what the mechanism does not protect against.
tags: [scitex-security-secret-grants]
---

# Just-in-time secret grants

Ordinary store entries (`09_password-store.md`) are encrypted to every host
key, so anything on those hosts can read them. A **restricted** secret is
encrypted only to the **keeper's** key. An agent asks for it with a reason
and a duration; the operator approves; the keeper releases it to that one
caller until the grant expires. Every step is audited.

```bash
printf '%s' "$X" | scitex-security secret encrypt --restricted -t dns-admin.gpg
scitex-security secret request dns-admin --reason "rotate the MX record" --ttl 30m   # stdout: grant id
scitex-security secret grant-status [--all] [--everyone] [--json]
scitex-security secret read-granted dns-admin | consumer --token-stdin               # stdout: the secret
scitex-security secret revoke dns-admin        # or a grant id; --all --yes; --dry-run
scitex-security secret retire dns-admin        # close grants, move the ciphertext to .retired/
```

## Life cycle

| State | Entered when | Leaves by |
|---|---|---|
| `pending` | `request` sent the operator one question with a one-time code | answer, lapse (`approval_window`), revoke |
| `approved` | a verified reply whose first line is `OK <code>` | TTL (starts at approval), revoke |
| `denied` | a verified `NO`, or 3 wrong codes | final |
| `expired` | not answered in time, or TTL over | final |
| `revoked` | `revoke` / `retire` (anyone who can reach the keeper) | final |
| `failed` | the question could not be sent | final |

`read-granted` works only for the Unix user and agent name that asked, while
the grant is `approved`. It prints to a pipe only (a terminal is refused
unless `--force-tty`) and has no file output: a copy on disk would outlive
the grant.

## Limits (each refusal is audited)

- Nothing is requestable until its name matches `allow`; `deny` wins.
- `max_ttl` (default 1h; never above 24h), `default_ttl` 30m.
- `max_pending` 3 open questions and `max_requests_per_hour` 5 per Unix user;
  one live grant per caller and secret.
- The reason is one line of 10 to 160 characters without control characters.
  The operator sees it marked as the agent's words.

## Keeper

```bash
scitex-security secret serve-grants --socket /run/scitex-grants/keeper.sock [--allow-uid N] [--dry-run]
```

Run it as a dedicated, locked account whose `GNUPGHOME` alone holds the
restricted key. Clients reach it through the socket
(`$SCITEX_SECURITY_GRANTS_SOCKET` or `secret_grants.socket`); the keeper takes
the caller's Unix user and process id from the kernel, never from the message.
The agent name is the caller's own claim inside that Unix user.

With no socket configured the calling process is its own keeper. That is
bookkeeping (ask, record, expire), not a barrier: the caller holds the key.

## Approval channels

The keeper acts only on a reply the channel marks `verified`, and only on its
first line. A channel has two operations (contract version 1):

| Operation | Meaning |
|---|---|
| `ask(Ask)` | put the question in front of the operator; raise on failure |
| `replies(since)` | return `Reply(event_id, reply_id, verified, text)`; `verified` only when the channel itself established that the operator answered this very question |

```yaml
# ~/.scitex/security/config.yaml (the keeper's)
secret_grants:
  allow: ["tmp-*", "dns-admin"]
  deny: []
  max_ttl: 1h
  channel: command            # or "package.module:factory"
  channel_options:
    ask:     [send-notice, --agent, "{agent}", --event-id, "{event_id}", --notice-file, "{notice_file}"]
    replies: [list-replies, --since-minutes, "{since_minutes}"]
```

`command` runs two programs. `ask` gets a scitex-notification `notice` (JSON,
kind NEEDS-YOU, one question; the recommended answer is always "deny") in a
private temp file that is wiped afterwards. `replies` prints one JSON object
per line: `{"event_id", "reply_id", "verified", "text"}`; only the JSON value
`true` verifies, and an unreadable line is an error.

## Audit

`<state>/audit.jsonl` (0600), one record per event: `stored`, `requested`,
`asked`, `request-refused`, `approved`, `reply-ignored`, `denied`, `released`,
`read-refused`, `expired`, `revoked`, `retired`, `failed`. Each record names
the SHA-256 of the previous line (`prev`); `GrantState.verify_audit()` finds an
edited, removed or inserted record. No record holds a code or a secret.

## Where things are

| What | Env | Config (`secret_grants`) | Default |
|---|---|---|---|
| state | `SCITEX_SECURITY_GRANTS_DIR` | `dir` | `~/.scitex/security/grants` |
| restricted store | `SCITEX_SECURITY_RESTRICTED_STORE` | `store` | `~/.scitex/security/restricted/store` |
| keeper public keys | `SCITEX_SECURITY_RESTRICTED_RECIPIENTS` | `recipients` | `~/.scitex/security/restricted/recipients/<name>/{fingerprint,public.asc}` |
| keeper socket | `SCITEX_SECURITY_GRANTS_SOCKET` | `socket` | unset |
| caller name | `SCITEX_SECURITY_AGENT_ID`, then `SCITEX_CARDS_AGENT_ID` | | login name; `--agent` overrides |

## What it does not protect against

- The approved caller during its window: it holds the plaintext. Give the
  secret a short expiry at its provider as well.
- Other processes of the same Unix user during the window.
- root on the keeper host, and anyone who can become the keeper account.
- An operator who approves a request he did not expect.
- A channel whose `verified` can be forged (for mail: whoever can send as the
  operator).

```python
from scitex_security.secret import GrantEngine, GrantSettings, Caller

engine = GrantEngine(GrantSettings.load(), channel)   # channel: ask() / replies()
grant = engine.request("dns-admin", "rotate the MX record", "30m", Caller.from_process())
engine.poll()                                          # settle pending grants
engine.read("dns-admin", Caller.from_process())        # -> bytes, or SecretError
```
