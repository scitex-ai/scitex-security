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
| `approved` | a verified reply whose first line satisfies every approval factor: by default `OK <code> <authenticator code>` | TTL (starts at approval), revoke |
| `denied` | a verified `NO`, or 3 wrong codes | final |
| `expired` | not answered in time, or TTL over | final |
| `revoked` | `revoke` (a caller's own grants; an administrator, anyone's), `retire`, or the stored secret changed after the request | final |
| `failed` | the question could not be sent | final |

`read-granted` works only for the caller identity that asked (below), while
the grant is `approved`, for the content that was stored when it was asked, and
by default once (`max_reads: 1`; `0` = until it expires). It prints to a pipe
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

The operator answers from his phone, often many minutes later. Do not poll
`grant-status` on a long cycle: the grant's time starts at approval, so pick
it up at once.

```bash
id=$(scitex-security secret request dns-admin --reason "rotate the MX record")
scitex-security secret grant-wait "$id" \
  && scitex-security secret read-granted dns-admin | consumer --token-stdin
# or in one step:
scitex-security secret request dns-admin --reason "rotate the MX record" --wait
```

`grant-wait TARGET` (a grant id, or a secret name = your newest grant for
it) asks the keeper every `--interval` seconds (default 5, 2 to 300) and
exits when the grant leaves `pending`:

| Exit | Meaning |
|---|---|
| 0 | approved: `read-granted` / `use` works now |
| 3 | denied (a `NO`, or 3 wrong codes) |
| 4 | expired (not answered in time, or the granted time is over) |
| 5 | revoked, or the operator could not be asked |
| 6 | still pending when `--timeout` ran out (the grant stays open) |
| 1 | no such grant among yours, or the keeper unreachable for 20 min |

stdout is the final state (`--json`: the grant). Each check is one
`status` call (through a relay, one SSH connection); the keeper reads its
mail at most once per `poll_interval` however often it is asked. A short
keeper outage is ridden out, including the relay client's back-off.

## Discovering capabilities

Run `scitex-security secret list-capabilities --json` from a registered relay host.
The keeper lists the use-only capabilities that its operator published for
that relay identity. Listings require no grant. Every use still requires the
normal request and approval. An older keeper must be upgraded to serve this
command.

For the keeper configuration, publish a description for each existing
use-only entry that the named host should discover. List names explicitly.
Keep descriptions suitable for all agents on that host.

```yaml
secret_grants:
  discoverable:
    compute-example:
      tmp-service-status: Read the service status through the keeper
```

An empty result means this relay has no published, available use-only
entries. Entries hidden from discovery may still be requestable by name under
`allow` and `deny`.

## Limits (each refusal is audited)

- Nothing is requestable until its name matches `allow`; `deny` wins.
- `max_ttl` (default 1h; never above 24h), `default_ttl` 30m.
- `approval_window` (default 60m; never above 24h): how long a request waits
  for the operator. The keeper reads its channel once more after the
  deadline and closes the request only then, up to 2 minutes later, so an
  answer sent just before the deadline still counts. The authenticator code
  in the answer must still be within `totp_max_age` when the keeper reads it:
  that clock starts when the code is shown in his app, not at the request.
- `max_pending` 1 open question keeper-wide (the authenticator code is not tied
  to one request, so two open questions would let an answer be moved between
  them); `max_pending_per_client` 1; `max_requests_per_hour` 5 per client; one
  live grant per caller and secret.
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
| `code` | the answer belongs to this grant | the one-time code sent with the question; anyone who can read the question knows it. Always required |
| `totp` | the answerer holds the operator's authenticator app | RFC 6238, 6 digits, 30 s steps. The secret exists only on the keeper, so reading or forging the operator's mail is not enough |
| `package.module:factory` | whatever it implements (`name`, `unready()`, `verify()`) | e.g. a passkey factor |

```bash
scitex-security secret enroll-totp                  # on the keeper, on a terminal: shows the QR code ONCE
scitex-security secret enroll-totp --confirm 123456 # activates it with one code from the app
```

- A request is refused while a factor is not ready (no authenticator enrolled).
- An authenticator step is accepted once, and only if newer than every step
  accepted before; it is used up even when the mailed code was wrong.
- Window: `totp_max_age` back (default `5m`, because the answer travels by mail
  and is read at the next poll) and one step ahead. `totp_max_age: 30s` gives
  the strict RFC window.
- Five wrong authenticator codes in ten minutes lock the factor for that time.
  Ten in 24 hours lock it until the operator runs `secret enroll-totp --unlock`
  on the keeper; the channel tells him when that happens.
- With `factors: [code]` the code in the question alone approves. The `mail`
  channel refuses to run that way.

## Keeper, relay and approval channels

Running the keeper, the relay for other hosts, and how the operator is asked
(`mail`, `command`, plug-ins): [11_secret-grant-keeper.md](11_secret-grant-keeper.md).

## Audit

`<state>/audit.jsonl` (0600), one record per event: `stored`, `requested`,
`asked`, `request-refused`, `approved`, `reply-ignored`, `totp-enrolled`, `totp-confirmed`, `denied`, `released`,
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

```python
from scitex_security.secret import GrantEngine, GrantSettings, Caller

engine = GrantEngine(GrantSettings.load(), channel)   # channel: ask() / replies()
grant = engine.request("dns-admin", "rotate the MX record", "30m", Caller.from_process())
engine.poll()                                          # settle pending grants
engine.read("dns-admin", Caller.from_process())        # -> bytes, or SecretError
```
