# Keeper: approve in the browser, not by mail

Status: design + keeper-side implementation on `feat/keeper-web-approve-20261222`
(base `1ee6583`). Nothing deployed.

Operator, 2026-12-22: typing "OK" and a code into a mail reply, and having to
notice that mail at all, is the worst part of the keeper. Fix it.

## 1. How it works today

| Step | Where | Code |
|---|---|---|
| Agent asks | fleet host → `ssh -T scitex-keeper` (account `gc-NAME`, forced `relay-grants --client NAME`) → keeper Unix socket | `secret request` / `secret exec`, `_grant_client.call_relay` → `relay` → `_grant_broker._answer` → `_grant_ops.dispatch` → `GrantEngine.request` |
| Keeper asks the operator | keeper's own mailbox (SMTP 587) | `_grant_mail.MailChannel.ask` / `compose`: "reply with just the 6 digits", match code as last line |
| Operator answers | mail reply, first line `123456` / `OK <code> 123456` / `NO` | `MailChannel.replies` (IMAP read-only, by the keeper's own Message-IDs) → `_grant_settle.settle_reply` → `_grant_factor.parse_decision` |
| Proof checked | keeper | `CodeFactor` (typed code, or the reply is threaded to THIS grant's question Message-ID) AND `TotpFactor` (RFC 6238, secret only in `totp.json` on the VPS, each step once, 5 min window for mail, lockouts) |
| Wrong answer | keeper mails a Japanese "could not approve" notice in the same thread | `_grant_reject` |
| Agent waits / uses | `grant-wait <id>` / `request --wait` (every 5 s); `read-granted` / `exec` / `exec-http` | `_grant_wait`, `GrantEngine.read`, `_grant_use` |
| Audit | hash-chained `audit` log on the keeper | `GrantState.audit`, `secret grant-history` |

The keeper runs on a Sakura VPS no agent can log in to (keeper-vps.md):
only the Unix socket, SSH only from the fleet address, one forced-command
account per fleet host, one pending request keeper-wide (`max_pending: 1`).

A browser console already exists (`scitex_security._django`, 0.8.1): an active
superuser lists pending grants and approves with the **request code from the
mail** + TOTP, through a `review_users` Unix account on the socket. It is not
used: it still needs the mail (for the code), and it assumes Django runs on the
keeper host, which scitex.ai (NAS, docker) does not.

## 2. Design

```
agent ──request──> keeper (VPS) ──notice mail (link only)──> operator
                       ▲                                         │ opens
                       │ ssh -T, forced relay-review             ▼
                       └──── scitex.ai /security/keeper/review/ (superuser + hub MFA)
                                    one tap: [Approve] + 6 digits, or [Refuse]
```

1. **Page.** scitex.ai mounts the existing `scitex_security._django` app.
   The review page lists pending grants (who, host, secret, release or
   use-only, reason as the agent's words, TTL, time left) with one TOTP field
   and two buttons, Approve and Refuse. Only an active superuser; scitex.ai
   already forces MFA on staff/superuser sessions (`StaffMFAMiddleware`).
2. **Second factor stays the keeper's.** Approve needs a fresh code from the
   keeper's own authenticator entry (secret only on the VPS). The hub never
   sees that secret; the hub's own login MFA is extra, not the proof.
   Passkey: see section 5.
3. **Binding without the mail code.** The grant ID comes from the operator's
   click on an authenticated page and reaches the keeper only through the
   review account. The keeper then lets the `code` factor be satisfied by that
   binding (`settle_reply(..., bound_grant=id)`), and only on the review path:
   no channel reply can set it. A typed request code is still checked if sent.
4. **Strict window.** A console approval accepts only a TOTP no older than
   `review_totp_max_age` (default 60 s) instead of the mail's 5 minutes, and
   each step is used once across all paths (existing `last_step` rule).
5. **Transport scitex.ai → VPS.** New forced command
   `secret relay-review --socket S`, analogous to `relay-grants`: one line in,
   only `review.pending` / `review.approve` / `review.deny`, only the fields
   `op agent grant_id totp request_code`, written to the socket. On the VPS it
   is the forced command of a new account (e.g. `gr-hub`) listed in
   `review_users` (refused if it is also a relay or admin account). The Django
   view reaches the keeper by `SCITEX_SECURITY_KEEPER_REVIEW_RELAY`
   (`["ssh", "-T", "scitex-keeper-review"]`) or, on the keeper host, by the
   old `SCITEX_SECURITY_KEEPER_REVIEW_SOCKET`.
6. **Mail becomes a notice.** With `channel_options.approve_url` set, the
   question mail has no code and no reply instructions: who, what, the
   agent's words, and "approve or refuse here: <url>". With
   `mail_replies: false` (the default once `approve_url` is set) the keeper
   no longer reads the mailbox for answers at all, so a mail reply can never
   approve. `serve-grants` refuses to start notice-only without a
   `review_users` account (otherwise nothing could ever be approved).
   Setting `channel: ""`-like "no mail at all" is left out on purpose: the
   operator must learn that someone waits; a later hub-side badge/push can
   replace the mail.
7. **Agents cannot approve.** Agents have no login on the VPS; the review
   account's SSH key lives on the scitex.ai host. An agent that can use that
   key (or owns the hub process) can list and refuse, but cannot approve
   without the operator's current authenticator code.
8. **Everything is logged.** `console-review` (approve) and `console-deny`
   audit records carry the operator label (`operator-<user pk>`), the review
   account's uid, the grant and `via: console`; `approved` carries
   `factors` and the `console:` reply ID. Codes are never recorded.
9. **Agent side unchanged.** `request`, `grant-wait`, `read-granted`, `exec`
   speak the same protocol; only the keeper and the hub change.

## 3. Residual risk (honest)

* A compromised scitex.ai web process (or an agent holding the review key)
  sees the TOTP the operator types and could submit it for a *different*
  pending grant within the 60 s window. Bounded by `max_pending: 1` (there is
  only one pending grant to choose), by each step being single-use (the
  operator's own submit then fails loudly), and by the audit. A passkey whose
  challenge contains the grant digest removes it (section 5).
* Refuse needs no second factor: whoever holds the review key can refuse
  requests (denial of service, logged). Accepted: refusing is the safe side.

## 4. What changes where

Keeper (this branch, scitex-security):

* `_grant_review.py`: approve with `grant_id` + `totp` (code optional);
  `review.deny`; strict console TOTP window; `via: console` audit.
* `_grant_settle.py`: `bound_grant` proof, only from the review path.
* `_grant_factor.py`: `CodeFactor` accepts the console binding; TOTP max age
  per proof.
* `_grant_model.py`: `review_totp_max_age` setting.
* `_grant_client.py` + `_grant_keeper_cli.py`: `relay_review` /
  `secret relay-review`.
* `_grant_mail.py`: `approve_url` notice mode, `mail_replies`.
* `_grant_cli.py`: `serve-grants` refuses notice-only without review users.
* `_django/review.py` + template: TOTP-only form, Refuse button, relay
  transport.

scitex.ai (scitex-hub, not done here):

* `INSTALLED_APPS += ["scitex_security._django"]`;
  `path("security/keeper/", include("scitex_security._django.urls"))`.
* Settings: `SCITEX_SECURITY_KEEPER_REVIEW_RELAY = ["ssh", "-T",
  "scitex-keeper-review"]`; a link (and later a badge) for superusers.
* The hub container needs `ssh`, the review key (0600, owned by the web
  user) and an ssh config entry with the pinned keeper host key.
* scitex-security in the hub image at the version that has this branch.

Owner (operator) steps, on the VPS console, after release:

1. Upgrade the keeper (`keeper-vps-upgrade.sh` with the new pinned version).
2. Create the review account (e.g. `gr-hub`, no shell, group
   `scitex-grants-sock`), its `authorized_keys` line
   `restrict,from="HUB_ADDR",command=".../scitex-security secret relay-review --socket S" ssh-ed25519 ...`
   and the matching sshd `Match User gr-hub` block (ForceCommand,
   no forwarding), firewall: SSH from the hub's egress address.
3. Keeper config: `review_users: [gr-hub]`,
   `channel_options.approve_url: https://scitex.ai/security/keeper/review/`
   (`mail_replies` then defaults to false), restart.
4. Optional: rename the authenticator entry so it reads "SciTeX keeper".

Steps 2 and 3 are `scripts/keeper-vps-review-setup.sh` (reviewed like the
bootstrap; run `--dry-run` first, then the same line without it):

    sudo bash /root/kr.sh /root/hub-review.pub HUB_ADDR https://scitex.ai/security/keeper/review/

It creates the account (default `gr-hub`), installs the key with
`restrict,from=,command=`, adds it to sshd's `AllowUsers` with a `Match User`
block (checked with `sshd -T`), opens SSH from `HUB_ADDR` only, sets
`review_users` and `approve_url`, checks the config with `serve-grants
--dry-run`, restarts the keeper and asks it `review.pending` through the new
account. Any failed step stops it; a rejected sshd file or keeper config is
put back. It prints the VPS's ed25519 host key fingerprint to pin on the hub.
Not yet run on a real VPS or in the Rocky container test.

## 5. Passkey (later)

The `ApprovalFactor` plug-in point takes a WebAuthn factor: the keeper stores
the passkey's public key (enrolled once on the console page), issues a
challenge = random nonce + SHA-256 of the grant's public fields, and verifies
the assertion (`rpId scitex.ai`, origin, user presence/verification, sign
count). That binds the approval cryptographically to the exact grant, so a
compromised hub cannot redirect it; the operator taps Face ID / fingerprint
instead of typing 6 digits. Needs P-256 ECDSA verification on the keeper
(`cryptography`, a new pinned dependency) and a small JS call on the page.
