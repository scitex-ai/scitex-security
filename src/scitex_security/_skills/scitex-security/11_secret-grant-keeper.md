---
description: |
  [TOPIC] Secret-grant keeper: service, relay and approval channels
  [DETAILS] Running the grant keeper (`secret serve-grants`) as a dedicated account, reaching it from other hosts through the forced-command relay (`secret relay-grants --client NAME`, one name per SSH key), administrator and client roles, and the approval channels (`mail` with its own mailbox, `command`, plug-ins): what counts as a verified reply and why the mail channel only runs with the authenticator factor.
tags: [scitex-security-secret-grant-keeper]
---

# Secret-grant keeper, relay and approval channels

The user-facing flow (request, read, revoke, limits, factors) is in
[10_secret-grants.md](10_secret-grants.md). This leaf is for whoever runs the
keeper.

## Operator commands on the keeper host (`keeper`)

The operator uses only these, as root or as himself, on the keeper host:

```bash
scitex-security keeper status          # 状態を見る / keeper status
scitex-security keeper list            # 保管中の秘密 / stored secrets
scitex-security keeper add NAME        # 秘密を保管 / store a secret
scitex-security keeper list-grants     # 貸出の状況 / current grants
scitex-security keeper allow PATTERN   # 貸出可にする / make lendable
```

Nothing to remember: the unit (`scitex-security-keeper.service`, or the
original `scitex-security-grants.service`) is read with `systemctl cat` for its
`User=`, venv (`ExecStart=`), `--socket` and `Environment=`; the account's home
comes from the password database; config is `<home>/.scitex/security/config.yaml`
and the store `<home>/.scitex/security/restricted/store` (or what the config
says). A command needing the keeper's files re-runs itself as that account:
`sudo -u <user> -H <venv>/bin/scitex-security keeper ...` (an argv list).

- `list` shows names, dates and sizes (never contents) and 貸出可/不可 under
  the current `allow`/`deny`. `add NAME` is `secret encrypt --restricted -t
  NAME.gpg` (hidden prompt, or stdin; `--replace`) and prints the exact
  `keeper allow NAME` when no pattern matches. `add NAME --dry-run` checks
  the name and prints the target path and lendability, reading no value and
  writing nothing. Replacing a stored secret asks on the terminal first;
  `--yes`/`-y` skips that (needed when the value is piped and no terminal).
- `list-grants` shows every grant of every caller, open and closed.
- `allow` alone prints allow/deny. `allow PATTERN` / `allow --remove PATTERN`
  edit `secret_grants.allow` (other keys kept; atomic; mode and owner kept;
  previous text in `config.yaml.prev`, since comments are not kept), then
  restart the unit when run as root, else print the one restart command.
- `login-guide --install` writes `/etc/profile.d/scitex-security-keeper.sh`,
  which prints the five lines above at every interactive login (root's too).
- `migrate-names` (dry run by default; `--apply` as root) renames the account
  `scitex-grants` to `scitex-security` and the unit to
  `scitex-security-keeper.service`: new system account in the same socket
  group (clients keep access), `/opt` and `/var/lib` dirs moved and chowned,
  venv script paths, the keeper config and relay `authorized_keys` rewritten
  (each kept as `.pre-migrate`), new unit written, old one disabled, new one
  started and verified active. A rollback note goes to
  `/root/scitex-security-keeper-migrate-rollback.txt`; `userdel scitex-grants`
  and removing the old unit file stay manual steps.

## Keeper

```bash
scitex-security secret serve-grants --socket /run/scitex-grants/keeper.sock [--allow-uid N] [--dry-run]
```

Run it as a dedicated, locked account whose `GNUPGHOME` alone holds the
restricted key. Clients reach it through the socket
(`$SCITEX_SECURITY_GRANTS_SOCKET` or `secret_grants.socket`); the keeper takes
the caller's Unix user and process id from the kernel, never from the message.
It checks its audit log at start and refuses to run on a broken one.

A keeper on another host is reached through a relay. On the keeper host one
login per client (listed in `relay_users`, or `--relay-user`) holds that
client's key, forcing its client name:

```
restrict,from="203.0.113.7",command="scitex-security secret relay-grants --socket S --client host-a" ssh-ed25519 AAAA...
```

The relay writes that name on the request, replacing whatever the remote side
sent, and passes on only request, grant-status, read-granted and revoke with
their known fields. It fails closed: the keeper refuses a client name from any
account that is not in `relay_users`, and the relay passes an answer on only
when the keeper says it bound the request to that name.

The relay account is what the keeper believes, so nothing but the relay may
reach the socket as that account. In `sshd_config`, besides `restrict` on
every key line:

```
Match User relay-account
    ForceCommand scitex-security secret relay-grants --socket S --client host-a
    DisableForwarding yes
    AllowStreamLocalForwarding no
    AllowTcpForwarding no
    X11Forwarding no
    PermitTTY no
```

`ForceCommand` overrides a key line's `command=`, so use one account per
client name. Without these, `ssh -L` to the socket would let a client claim
any name. Clients set `secret_grants.relay` (or
`$SCITEX_SECURITY_GRANTS_RELAY`), for example `[ssh, -T, keeper-host]`.

The client backs off from a keeper it cannot reach: a failed connection (no
answer, ssh exit 255) is tried at most 3 times with jittered exponential
delays, then later calls of that user wait out a doubling cool-down (30 s to
15 min, in `<security root>/relay-backoff.json`) without connecting. Hosts
behind one address share sshd's per-source penalties on the keeper host, so a
retry loop on one host would otherwise lock all of them out. A refusal by the
keeper is an answer: never retried, and it clears the cool-down.

With neither a socket nor a relay configured the calling process is its own
keeper and administrator. That is bookkeeping (ask, record, expire), not a
barrier: the caller holds the key, and the authenticator secret with it.

## Approval channels

The keeper acts only on a reply the channel marks `verified`, and only on its
first line. A channel has two operations (contract version 1):

| Operation | Meaning |
|---|---|
| `ask(Ask)` | put the question in front of the operator; raise on failure. A channel with `binds_replies = True` returns the question's reference (mail: its Message-ID), which the keeper keeps on the grant |
| `replies(since)` | return `Reply(event_id, reply_id, verified, text, thread="")`; `verified` only when the channel itself established that the operator answered this very question; `thread` the reference of the question answered (binding channels only) |

```yaml
# ~/.scitex/security/config.yaml (the keeper's)
secret_grants:
  allow: ["tmp-*", "dns-admin"]
  deny: []
  max_ttl: 1h
  channel: command            # or mail, or "package.module:factory"
  channel_options:
    trust_command_verified: true
    ask:     [send-notice, --agent, "{agent}", --event-id, "{event_id}", --notice-file, "{notice_file}"]
    replies: [list-replies, --since-minutes, "{since_minutes}"]
```

`mail` is for a keeper that runs apart from the agents: it sends the question
from a mailbox of its own (SMTP) and reads the answers from that mailbox (IMAP,
opened read-only), so no agent stands between the keeper and the operator.

```yaml
secret_grants:
  channel: mail
  channel_options:
    address: keeper@example.org        # used by the keeper only
    operator: operator@example.org
    password_file: ~/.scitex/security/mail-password   # 0600, owned by the keeper
    smtp: {host: smtp.example.org, port: 465, security: ssl}   # or 587 / starttls
    imap: {host: imap.example.org, port: 993}
    language: ja                       # (default) or en
    subject: "[SciTeX keeper] {title}" # (default)
    authserv_id: mx.example.org        # optional, see below
```

A reply is verified when it has exactly one From address (the operator's),
is addressed to the keeper's mailbox, and names in `In-Reply-To` / `References`
the Message-ID of a question this keeper sent (a matching subject is not
enough). That is all mail can show, and it is not proof of who wrote it: a From
line, a thread reference and an `Authentication-Results` header can all be
forged. So:

- **The `mail` channel only runs with the `totp` factor.** No setting turns
  that off; the authenticator code is the proof and mail is the carrier.
- **The thread binds the answer.** Each question gets a random Message-ID made
  by the keeper and kept on the grant; a verified reply naming it answers that
  grant without the typed request code, so the operator replies with the six
  digits of his authenticator only. A reply threaded to another grant's
  question does not count for this one. A typed code still works and must match.
- The question is short (the operator reads it on a phone), for example:

  ```text
  Subject: [SciTeX keeper] 承認? tmp-token → agent-a (30分)

  貸し出し: agent-a（dummy-host）が秘密「tmp-token」を 30分 受け取りたいと依頼しています。
  エージェントの言葉: 「rotate the dummy record」
  承認するなら、認証アプリの 6 桁だけを返信してください。拒否は NO（返信しなければ 1時間 後に失効）
  （照合コード: 399S-QJ9E — 入力不要）
  ```

  A use policy adds one line (`許される使い方: ...`); use-only requests start
  with `使用のみ:` and say the value is not handed over.
- `Authentication-Results` is ignored unless `authserv_id` names the receiving
  server and `trust_authentication_results: true` states that this server
  writes the header itself and strips forged ones. Then any "fail" rejects.
- Answers are looked up by the Message-IDs of open questions, oldest first;
  other mail is not read. More than 50 answers to open questions is an error.
- `serve-grants --dry-run` logs in to both servers.

Standard library only; any IMAP/SMTP provider with TLS. Unencrypted connections
are refused except to localhost.

`command` hands the decision "which reply is verified" to two programs, so it
needs `channel_options.trust_command_verified: true` to run at all.

`command` runs two programs. `ask` gets a scitex-notification `notice` (JSON,
kind NEEDS-YOU, one question; the recommended answer is always "deny") in a
private temp file that is wiped afterwards. `replies` prints one JSON object
per line: `{"event_id", "reply_id", "verified", "text"}`; only the JSON value
`true` verifies, and an unreadable line is an error.
