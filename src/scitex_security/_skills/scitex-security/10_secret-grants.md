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

**THE way an agent uses a borrowed secret is `secret exec`** — one command
that reuses the live grant or asks and waits, then runs the tool with the value
in its environment (no home-made scripts, no pipes, no copies):
[16_secret-exec.md](16_secret-exec.md).

```bash
scitex-security secret exec github-admin-20261222-to-20271222 --reason "..." -- gh repo create …
printf '%s' "$X" | scitex-security secret encrypt --restricted -t dns-admin.gpg
scitex-security secret request dns-admin --reason "rotate the MX record" --ttl 2h    # stdout: grant id
scitex-security secret grant-wait <grant-id>    # blocks until answered; exit 0 = approved
scitex-security secret grant-status [--all] [--everyone] [--json]
scitex-security secret read-granted dns-admin | consumer --token-stdin               # stdout: the secret
scitex-security secret revoke dns-admin        # or a grant id; --all --yes; --dry-run
scitex-security secret retire dns-admin        # close grants, move the ciphertext to .retired/
```

## Life cycle

| State | Entered when | Leaves by |
|---|---|---|
| `pending` | `request` sent the operator one question with a one-time code | answer, lapse (`approval_window`, default 60m), revoke |
| `approved` | a verified reply whose first line satisfies every approval factor: by default the authenticator code in a reply threaded to the question (mail), or `OK <code> <authenticator code>` | TTL (starts at approval), revoke |
| `denied` | a verified `NO`, or 3 wrong codes | final |
| `expired` | not answered in time, or TTL over | final |
| `revoked` | `revoke` (a caller's own grants; an administrator, anyone's), `retire`, or the stored secret changed after the request | final |
| `failed` | the question could not be sent | final |

`read-granted` works only for the caller identity that asked (below), while
the grant is `approved`, for the content that was stored when it was asked, and
any number of times until it expires (`max_reads: 0`, the default since
2026-12-22; `N` = at most N reads). It prints to a pipe
only (a terminal is refused unless `--force-tty`) and has no file output: a
copy on disk would outlive the grant. The keeper decrypts into memory, never
into a file.

## Who a caller is

Never what the request says. The keeper takes it from the transport:

| Caller | Identity the grant is bound to | May do |
|---|---|---|
| through the relay | the `--client NAME` of the forced command, i.e. the SSH key the keeper's administrator installed | request, grant-status (own), read-granted, revoke (own) |
| a local user on the keeper host | its Unix user (from the kernel) | the same |
| administrator: the keeper's own account, root, `admin_users` | its Unix user | also: see and revoke everyone's grants, `encrypt --restricted` (store, `--replace`), `retire` |

The `agent` name in a request is a label the caller chose. It tells requests
apart and is shown to the operator; access is never decided on it.

## Waiting for the answer

`grant-wait <id>` or `request --wait` blocks until the grant is answered:
[15_grant-wait.md](15_grant-wait.md).

## Discovering capabilities

Run `scitex-security secret list-capabilities --json` from a registered relay host.
The keeper lists the use-only capabilities that its operator published for
that relay identity. Listings require no grant. Every use still requires the
normal request and approval. On the keeper, publish a description per
use-only entry the named host should discover (names listed explicitly):

```yaml
secret_grants:
  discoverable:
    compute-example:
      tmp-service-status: Read the service status through the keeper
```

An empty result means this relay has no published, available use-only
entries. Entries hidden from discovery may still be requestable by name under
`allow` and `deny`.

## Limits (each refusal is audited, and is an error saying what to do)

Session-friendly defaults (the operator's decision, 2026-12-22): a value in
the keeper's config wins; tune with `keeper configure --set KEY=VALUE`.

- Nothing is requestable until its name matches `allow`; `deny` wins.
- `max_ttl` (default 8h; never above 24h), `default_ttl` 2h.
- `approval_window` (default 60m; never above 24h): how long a request waits
  for the operator. The keeper reads its channel once more after the
  deadline and closes the request only then, up to 2 minutes later, so an
  answer sent just before the deadline still counts. The authenticator code
  in the answer must still be within `totp_max_age` when the keeper reads it:
  that clock starts when the code is shown in his app, not at the request.
- `max_pending` 1 open question keeper-wide (an authenticator code is not
  tied to one request); `max_pending_per_client` 1; `max_requests_per_hour`
  20 per client; one live grant per caller and secret.
- A stored ciphertext must be encrypted to exactly the pinned keys
  (`recipient_fingerprints`, else the keeper's own key directory): one recipient
  more or fewer is refused.
- The reason is one line of 10 to 160 characters without control characters.
  The operator sees it marked as the agent's words.

## Approval factors

A factor decides what an answer must prove. All configured factors must
accept the same answer (`secret_grants.factors`, default `[code, totp]`).

| Factor | Proves | Notes |
|---|---|---|
| `code` | the answer belongs to this grant | Always required. The one-time code typed back, or (mail, `binds_replies`) a VERIFIED reply threaded to this grant's question or to the keeper's "承認できませんでした" notice about it (Message-IDs made by the keeper, kept on the grant). It binds, it does not authenticate; a typed code must match |
| `totp` | the answerer holds the operator's authenticator app | RFC 6238, 6 digits, 30 s steps. The secret exists only on the keeper, so reading or forging the operator's mail is not enough |
| `package.module:factory` | whatever it implements (`name`, `unready()`, `verify()`) | e.g. a passkey factor |

```bash
scitex-security secret enroll-totp                  # on the keeper, on a terminal: shows the QR code ONCE
scitex-security secret enroll-totp --confirm 123456 # activates it with one code from the app
```

- A verified answer that does not count is never silent: the operator gets
  one notice in his thread (why, what to send, until when; at most one per
  grant per 5 minutes) and the agent sees the reason (16_secret-exec.md).
- An authenticator step is accepted once, and only if newer than every step
  accepted before.
- Window: `totp_max_age` back (default `5m`, because the answer travels by mail
  and is read at the next poll) and one step ahead. `totp_max_age: 30s` gives
  the strict RFC window.
- Five wrong authenticator codes in ten minutes lock the factor for that time.
  Ten in 24 hours lock it until the operator runs `secret enroll-totp --unlock`
  on the keeper; the channel tells him when that happens.
- The answer's first line: `123456` (the authenticator code alone, on the
  mail channel), `OK 123456`, `ok123456`, `はい 123456`, or the older
  `OK <code> 123456`; full-width characters and spaces are fine. Refusal:
  `NO`, `いいえ`, `拒否`.
- With `factors: [code]` the code in the question alone approves. The `mail`
  channel refuses to run that way.

## Keeper, relay and approval channels

Running the keeper, the relay for other hosts, and how the operator is asked
(`mail`, `command`, plug-ins): [11_secret-grant-keeper.md](11_secret-grant-keeper.md).

## Audit

`<state>/audit.jsonl` (0600), one record per event: `stored`, `requested`,
`asked`, `request-refused`, `approved`, `reply-ignored`, `rejection-sent`,
`denied`, `released`, `read-refused`, `expired`, `revoked`, … Each record names
the SHA-256 of the previous line (`prev`); `GrantState.verify_audit()` finds an
edited, removed or inserted record. No record holds a code or a secret.

## Where things are

| What | Env | Config (`secret_grants`) | Default |
|---|---|---|---|
| state | `SCITEX_SECURITY_GRANTS_DIR` | `dir` | `~/.scitex/security/grants` |
| restricted store | `SCITEX_SECURITY_RESTRICTED_STORE` | `store` | `~/.scitex/security/restricted/store` |
| keeper public keys | `SCITEX_SECURITY_RESTRICTED_RECIPIENTS` | `recipients` | `~/.scitex/security/restricted/recipients/<name>/{fingerprint,public.asc}` |
| keeper socket | `SCITEX_SECURITY_GRANTS_SOCKET` | `socket` | unset |
| relay to a remote keeper | `SCITEX_SECURITY_GRANTS_RELAY` | `relay` | unset |
| authenticator secret and replay state | | | `<state>/totp.json` (0600, keeper only) |
| caller name | `SCITEX_SECURITY_AGENT_ID`, then `SCITEX_CARDS_AGENT_ID` | | login name; `--agent` overrides |

## What it does not protect against

- The approved caller during its window: it holds the plaintext. Give the
  secret a short expiry at its provider as well.
- Other processes of the same Unix user during the window.
- root on the keeper host, and anyone who can become the keeper account.
- An operator who approves a request he did not expect.
- A channel whose `verified` can be forged (for mail: whoever can send as the
  operator).

Python: `GrantEngine(GrantSettings.load(), channel)` with `.request(name,
reason, ttl, caller)`, `.poll()`, `.read(name, caller)` (bytes or `SecretError`).
