# Changelog

All notable changes to `scitex-security` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The keeper's approval mail shows the question as a picture: one large sentence, three icons with their
  meaning in words (who, which key, for how long), the host right under the agent's name, and how to answer. The
  complete plain text stays in the same mail; nothing is loaded from the network.
- An HTML-only reply is read with a line break wherever the screen shows one, so `NO` directly before the quoted
  mail is a refusal.

## [0.15.1] - 2026-12-31

The first published version of 0.15; 0.15.0 was tagged but never uploaded. It holds everything listed under 0.15.0.

### Changed

- Releases use the program shared by all SciTeX packages: the tag must be a step of main with green checks, and
  exactly the inspected files are uploaded.

## [0.15.0] - 2026-12-31 (not published)

### Added

- `secret_grants.enforce_github_admin` (off by default): entries named `github-admin*` or `bound-*` can only be used
  for one reviewed operation, over a relay that belongs to one client. An entry without such a rule is refused.
  - `bound_http`: one approved HTTP request.
  - `bound_script`: one start of a script whose full SHA-256 was approved (`secret request --script-sha`,
    `secret exec-script`). The credential reaches the script and its children in `GH_TOKEN`; review the whole script.
- `scripts/keeper-bound/`: setup, limits and a self-test with invented keys.

### Changed

- README: how to type a password hidden, and what `round-trip verified` means.

## [0.14.0] - 2026-12-26

### Added

- `credentials put` takes several payloads and asks for the values itself: typed twice, hidden, each tested once at
  the mail server, then `install` typed once for the list. It asks nothing while a host does not answer or holds
  another manifest (`--without HOST` leaves one out), asks again for a refused value, and tests nothing more after
  two refusals, before a provider locks the address. The new encrypted files end up in one directory for one PR.
  `--value-stdin` still works for one payload; `--yes` now needs it.
- `credentials put --reference PAYLOAD`: the configured reference payload can get a new value too, compared with
  another entry.

### Fixed

- `credentials approve --dry-run` and `put --dry-run` on a machine without `sudo` say that the issuer key is not
  available. They ended with "cannot run sudo".

## [0.13.2] - 2026-12-25

### Fixed

- The wheel carries the CLI audit dictionary (`scitex_security/_cli_audit_dict.yaml`), so the audit of the umbrella `scitex`
  knows that `credentials add` has no `--yes` on purpose. No command changed.

## [0.13.1] - 2026-12-25

0.13.0 was tagged but never published.

### Fixed

- `credentials` rollouts: a host without `/usr/bin/python3` says so. It reported an empty signature
  (`gpgv VALIDSIG primary=`), which sent the reader the wrong way.

## [0.13.0] - 2026-12-25

### Added

- `host check [--json]` and `scitex_security.host.check_host()`: is this machine running its repaired kernel, or is it only installed? Also: restart due and since when, waiting security updates and the age of the package lists, automatic updates, end of support, and kernel modules forbidden in `/etc/modprobe.d` that are loaded all the same. Reads only, without root or network, on Ubuntu and Debian. Exit 0 good, 1 something to do, 2 could not be determined; an unknown is never reported as good.
- `credentials add NAME --ciphertext F --sha256 X [--kind K] [--dry-run]`: add a NEW already-encrypted payload to the signed manifest. `approve` and `put` only change an existing entry, so a new consumer had no supported path. The same pre-signing checks as `approve` apply (pinned hash, recipients equal to the reference payload's, one clean decrypt), plus: a plain `*.gpg` name not yet in the manifest; a kind in `approvable_kinds` (default `secret_value`), never `shell_config`; and a candidate equal to the installed manifest plus exactly that entry and a new generation. **No `--yes`:** signing and installing always need `install` typed on a terminal; piped input is refused. It refuses to proceed unless the issuer signing key is usable (controller only). A new per-host installer mode, `new`, re-checks the single-entry delta and verifies both the new payload and the reference payload, rolling back if either does not verify. Decisions go to the 0600 log with names and hashes only.
- `credentials install-bundle DIR [--dry-run] [--yes]`: sends a kept, already signed bundle to the hosts that miss it, with the same manifest and signature. It can be repeated: a host that already has the change is only verified again (a failure is reported and changes nothing there), and a host with an unrelated or later manifest is not written to. DIR must be the user's own, not writable by others; it is only read, and the hosts get a checked private copy.
- `scitex_security.password`: random passwords from the standard-library `secrets` module, at least one character from every enabled class, uniform over the allowed characters (whole candidates are redrawn, so no class bias). `generate(length, count, classes, allowed_symbols, avoid_lookalikes)` checks a request against the rules and returns the passwords with `entropy_bits`; `rules()` is the rule set (alphabets, defaults, limits); `snippets()` is the standalone Python and JavaScript reference code as text. `scitex-security password make` and `password show-rules` are the command line. Taken from the SciTeX Hub, so that there is one source; the Hub still has its own copy.

### Fixed

- `credentials approve`, `put`, `remove`, `add` and `rotate-credential`, when a host fails: the
  controller is installed first and the rollout stops, with a failing exit status, unless it passes
  (also when it is skipped); a host returns to its previous manifest and signature when the new or
  the reference payload does not verify or a file cannot be moved, even if the connection to it is
  lost; running the same bundle again completes an interrupted install; and the report lists which
  manifest each host has and the command that finishes the work.
- `credentials remove` also reaches a host that never had the entry.
- A program that cannot be started (for example a missing `gpgv`) ends the command with one line.
- Key-injecting HTTP proxy: an upstream whose first address refuses the connection (often IPv6)
  is reached at its next one; the request failed before. As before, the name is resolved once and
  refused when any of its addresses is not allowed, and a failing certificate ends the request.
- `domains watch`: a `new-cert` event now needs a certificate issued no
  earlier than 7 days before the previous run. crt.sh sometimes answers an
  exact-name query with an empty list and returns months-old certificates
  on a later day, which was reported as a new certificate.

### Changed

- `credentials approve`, `put`, `remove` and `rotate-credential` read the typed `install` from the
  terminal, not from stdin; only what is typed after the prompt counts. In a script use `--yes`
  (not available for `rotate-credential`).
- The signature of the installed manifest is verified against the pinned issuer before a new
  manifest is built on it.
- Hosts only move forward: a host refuses a manifest it has had before, and one whose `generation`
  time is not later than the installed one's. To return to an earlier value, approve it again.
- The time of a new `generation` is the controller's clock, or one second after the installed
  generation if that is later (`add`, `approve`, `put`, `remove`; a rotation keeps the generation).
- A project's `.scitex/security/config.yaml` may no longer set the trust settings (`trust_dir`,
  `issuer_fingerprint`, `signing_home`, `verifier`, `gpgv`, `python`) for `rotate-credential` and
  the `credentials` commands, `status` and `check` included. Use the user's config, `--config` or
  `$SCITEX_SECURITY_CONFIG`.
- **Please note when updating:** `approvable_kinds` now defaults to `[email_value, secret_value]`
  (before: `[email_value]`). On a fleet whose config does not set the list, `credentials approve`,
  `put` and `remove`, also with `--yes`, can now change `secret_value` entries. Set
  `approvable_kinds: [email_value]` to keep the old behaviour; `credentials add` then refuses that
  kind. `shell_config` is still never allowed.
- CI: the checks (tests, import, audit, docs) run on GitHub's own machines when the organization
  variable `CI_CHECKS_RUNS_ON` says so. Releases stay on our runners.

## [0.12.0] - 2026-12-23

### Added

- `secret relay-review --pending-only`: a forced command for a login that must
  only notice that a request waits. It passes `review.pending` alone and cuts
  the answer to the grant ids; approving and refusing are not available.

## [0.11.1] - 2026-12-23

### Changed

- The Japanese approval mail gives who, which key, how long and the agent's
  reason as a label with its value on the next line, then how to approve and
  refuse. Its subject starts with the agent and the duration. What a reply
  means is unchanged.

### Security

- The approval mail shows the requester's reason on one line of at most 80
  characters, without links, hidden or direction-changing characters, so it
  cannot imitate a line or a link of the keeper's own.

## [0.11.0] - 2026-12-23

### Added

- `scitex_security.secrets_in_text`: finds keys and tokens left in a text or in
  files, by 15 shapes that belong to one service; it names the kind and the line
  and never holds the value.
- `scitex_security.virus_scan`: asks a ClamAV server on your own network whether
  a file is malware. A scan that did not happen raises; it is never "clean".

## [0.10.3] - 2026-12-22

### Fixed

- With both `channel_options.approve_url` and `mail_replies: true`, the
  question mail said "do not reply" although a reply with the six digits
  approves. It now gives the page link first and the reply as the way out
  when the page does not open.

## [0.10.2] - 2026-12-22

### Fixed

- `exec-http` could return part of an upstream reply as if it were the whole
  one, when the deadline cut the connection between two reads or the upstream
  hung up before sending all of its declared length. Both are refused now
  ("too slow" / "ended before the whole response arrived").

## [0.10.1] - 2026-12-22

### Fixed

- `serve-proxy` no longer leaves its private directory (socket, TCP key
  file) behind when stopped right after it prints its socket: a SIGTERM
  that arrived while it was still announcing itself raised `SystemExit`
  outside the cleanup and also left the previous SIGTERM handler in place.
  Creating the directory, announcing and serving now all sit inside the
  cleanup; a second SIGTERM is ignored while cleaning up.

## [0.10.0] - 2026-12-22

### Added

- Approve on the console page instead of by mail: `review.approve` needs
  only the grant the operator picked and his authenticator code (window
  `review_totp_max_age`, default 60 s); `review.deny` refuses with one tap.
  Audited as `console-review` / `console-deny` with `via: console`; a wrong
  console code is shown on the page, not mailed. Design:
  `docs/keeper-web-approval.md`.
- `secret relay-review`: forced command for a console on another host
  (scitex.ai); passes only the review operations and their fields. Django:
  `SCITEX_SECURITY_KEEPER_REVIEW_RELAY`.
- Mail notice mode: `channel_options.approve_url` makes the question a
  notice with that link and no code; `mail_replies` (default false with
  `approve_url`) stops reading the mailbox for answers. `serve-grants`
  refuses notice mode without `review_users`.
- `scripts/keeper-vps-review-setup.sh`: one-shot VPS console setup for the
  review account (forced `relay-review`, key, sshd `Match` block, firewall
  rule from the hub's address, `review_users` + `approve_url`, keeper
  restart), each step verified; `--dry-run` changes nothing.
- `secret exec NAME [--env VAR ...] [--ttl] [--reason] [--real-binary PATH]
  [--dry-run] -- CMD ...`: THE way an agent uses a borrowed secret. Reuses
  the caller's live grant (no new approval) or asks and waits, prints each
  refusal as it happens, runs CMD with the value in its environment
  (`github-*`: `GH_TOKEN` + `GITHUB_TOKEN`), exits with CMD's status, never
  prints the value. Warns loudly when CMD resolves to a script/wrapper.
- Fail loud to the operator: a VERIFIED reply refused by a factor (wrong,
  stale or used authenticator code, another request's thread, lockout,
  unreadable first line) or arriving after the request lapsed gets ONE
  Japanese notice threaded to his reply (reason, what to send, until when;
  at most one per grant per 5 minutes; digits never echoed). New six digits
  in reply to that notice approve the open grant (`Grant.thread_refs`).
- Fail loud to the agent: every outcome is a note on the grant (`notes`,
  `last_refusal` in `grant-status`), kept after a revoke; `grant-wait` /
  `request --wait` print notes as they appear. Every refused request names
  what to do instead (`_grant_hints`).
- `keeper configure [--set KEY=VALUE ...] [--dry-run]`: show or tune the
  lending limits in the keeper config (atomic, mode/owner kept, restart as
  root), for deployments that pin the old strict values.

### Changed

- The Django review form asks for the authenticator code only (no request
  code) and has a Refuse button. Mail wording moved to
  `secret/_grant_mail_text.py` (re-exported from `_grant_mail`).
- Session-friendly defaults (values chosen by the keeper's maintainer after the
  operator asked for more flexibility, 2026-12-22):
  `max_reads` 0 (any number of reads until expiry; was 1), `default_ttl`
  2h (was 30m), `max_ttl` 8h (was 1h; ceiling still 24h),
  `max_requests_per_hour` 20 (was 5). Explicit config values still win.
  Approval, TOTP, allow/deny, one live grant per caller+secret and
  `max_pending` 1 are unchanged.

- Approving by mail takes only the authenticator's six digits. The `code`
  factor is now also satisfied by the reply's threading on a channel that
  binds replies (`binds_replies`; the `mail` channel): a VERIFIED reply
  (verification unchanged) whose `In-Reply-To` / `References` name the
  Message-ID of the grant's own question is bound to that grant. The
  Message-ID is now random from `secrets` (not `make_msgid`) and is kept on
  the grant (`question_ref`); a reply threaded to another grant's question
  does not count. A typed request code still works and must match. The
  `command` channel and plug-ins still need the typed code.
- Accepted first lines: `123456`, `OK 123456`, `ok123456`, `はい 123456`,
  `OK <code> 123456` (full-width ok); refusals `NO`, `いいえ`, `拒否`. TOTP
  rules (replay, age, lockout) are unchanged.
- The mail question is at most five short lines, Japanese by default
  (`language: ja`), subject `[SciTeX keeper] 承認? <secret> → <agent> (<ttl>)`;
  the request code is only a last line marked 入力不要. `max_pending` stays 1
  (could be revisited now that the thread binds the answer).

### Added

- `scitex-security keeper ...`: the operator's commands on the keeper host,
  with nothing to remember (no `sudo -u`, no venv path, no config path).
  The deployment is found from the systemd unit (`User=`, `ExecStart=` venv,
  `--socket`, `Environment=`) and the account's home; both the new names
  (`scitex-security`, `scitex-security-keeper.service`) and the original
  ones (`scitex-grants`, `scitex-security-grants.service`) are recognised.
  A command that needs the keeper's files re-runs itself as the keeper
  account through `sudo -u USER -H VENV/bin/scitex-security keeper ...`.
  - `keeper status`: service state, account, venv, config, store, number
    of secrets, allow/deny patterns, live grants.
  - `keeper list [--json]`: stored restricted secrets with date and size
    (never contents), marked 貸出可/不可 under the current allow/deny.
  - `keeper add NAME [--replace] [--dry-run] [--yes]`: `secret encrypt
    --restricted` (same code path), hidden prompt or stdin; prints the
    `keeper allow` command when the name is not lendable. `--dry-run`
    checks the name and reports the target path and lendability without
    reading the value or writing anything; replacing a stored secret asks
    for confirmation on the terminal, which `--yes/-y` skips.
  - `keeper list-grants [--json]`: every grant of every caller as a table.
  - `keeper allow [PATTERN] [--remove PATTERN]`: show or edit
    `secret_grants.allow`; other keys kept, atomic write with the file's
    mode and owner, previous text in `config.yaml.prev`; restarts the
    keeper when run as root, otherwise prints the restart command.
  - `keeper login-guide --install | --print`: the five commands at every
    interactive login (`/etc/profile.d/scitex-security-keeper.sh`).
  - `keeper migrate-names [--dry-run | --apply]`: rename the account to
    `scitex-security` and the unit to `scitex-security-keeper.service`.
    Dry run by default; `--apply` needs root and the old unit, keeps the
    socket group, keeps `.pre-migrate` copies of edited files, verifies the
    new service is active and writes a rollback note. Removing the old
    account (`userdel scitex-grants`) stays a manual step.

## [0.9.1] - 2026-12-13

### Added

- `secret grant-wait TARGET` and `secret request --wait` block until a
  grant is approved, denied or closed. They check the keeper every few
  seconds (`--interval`, default 5 s) and exit with the outcome: 0 approved,
  3 denied, 4 expired, 5 revoked or failed, 6 still pending at `--timeout`.
  An approved grant is picked up at once, instead of at the agent's next
  check minutes later. A short keeper outage, including the relay client's
  back-off, does not end the wait. The keeper needs no upgrade for this.

### Changed

- A pending request now waits 60 minutes for the operator's answer
  (`secret_grants.approval_window`, was 30 minutes; capped at 24 hours).
  Several requests lapsed while the operator answered from his phone.
  Trade-off: a question stays answerable twice as long. The one-time code,
  the authenticator code, the single open question keeper-wide and the
  one pending request per client are unchanged, so one more answer is
  needed for approval. The keeper-wide limit now holds its slot for up to
  an hour; an agent that no longer needs the secret should revoke its
  request.
- The keeper reads the operator's answers before it closes a request as
  not answered, and reads them once more after the deadline whatever the
  poll interval. A request is closed up to 2 minutes after the deadline.
  Before, an answer sent just before the deadline was lost when the next
  mail read came after it. Trade-off: an answer that arrives within those
  2 minutes still approves; it still needs a fresh authenticator code.
- The authenticator window is unchanged (5 minutes back from when the
  keeper reads the answer, one step ahead). The 60-minute answer window
  does not lengthen it: the 6 digits must be from the moment of replying.

## [0.9.0] - 2026-12-10

### Added

- `secret list-capabilities` lists the use-only capabilities published by the
  Keeper for the authenticated relay host. Discovery returns a request name
  and a description and leaves grant approval in the existing request flow.
  The Keeper and client need this version for discovery.

## [0.8.1] - 2026-12-09

The v0.8.0 tag did not produce a published package. This release includes its
Keeper console and relay changes.

### Added

- On the Keeper host, `secret grant-history` verifies the audit chain and
  exports recent grant events for operator review.
- The optional Django console shows grant history and pending approvals. Its
  session-authenticated API provides recent events, pending requests, and
  approval submission.
- A dedicated Unix review role lists pending requests and submits approval
  proofs. Keeper verifies the original email challenge and TOTP, and logs
  the reviewing operator without recording either code.

### Fixed

- Verify the Keeper's protection against same-user reads and core dumps on
  native Linux and in rootless containers.
- The relay client backs off from a keeper it cannot reach. A transport failure (no answer and ssh's exit status 255: refused, reset, throttled) is retried at most 3 times in all, after exponential delays with full jitter (2 s base, 30 s cap). After a failed call, later calls of the same user wait out a cool-down that doubles per failed call (30 s up to 15 min) and fail fast without connecting; the first answer from the keeper, a refusal included, clears it. State: `<security root>/relay-backoff.json` (0600, times and a count only). Why: fleet hosts often share one address, and sshd's per-source penalties (`PerSourcePenalties`) refuse that address after a few failed logins, so one agent's retry loop could lock every host out of the keeper. A refusal by the keeper is never retried.
- The client half of `_grant_broker` (`call`, `call_relay`, the relay's forced command `relay`) moved to `secret/_grant_client.py`; the old import path still works.

## [0.7.0] - 2026-12-07

### Added (0.7.0: agent-blind use; protocol 2)

- Use policies for restricted secrets (`secret encrypt --restricted --policy FILE`): declared by the administrator, checked and kept by the keeper, quoted in the approval question, pinned by SHA-256 in each grant. A secret with a declared use is use-only by default: the keeper refuses to release it. Replacing a value without `--policy` keeps its policy. Secrets without a policy behave as before.
- Key-injecting HTTP proxy (`http.forward`; `secret exec-http`, `secret serve-proxy`): the keeper adds the credential and forwards one request to the single https upstream of the policy, within its `METHOD /path` allow-list, over verified TLS to an address resolved once and checked to be public; redirects are not followed; echoes of the credential are removed and response headers are allow-listed; size and time limits. Keeper settings `upstream_ca_file`, `upstream_private_ok`, `http_timeout`, `http_max_request_bytes`, `http_max_response_bytes`.
- SSH certificates (`ssh.certify`; `secret login-ssh`, `secret sign-ssh-key`): the keeper signs a throwaway public key with a CA key it holds, for the policy's principals only, valid minutes and never past the grant, with no extensions unless listed. The CA key is never written to disk or returned.
- `scitex_security.secret.use` (`request`, `status`, `revoke`, `http`, `ssh`, `ssh_certificate`) and `NoGrantError`; uses without a grant exit 3.
- Relay/socket protocol version 2. A version 1 request is refused with a note naming the side to update; keeper and clients must be updated together.
- Hardening after review: request paths are brought to one canonical form (paths an upstream could read differently are refused) and optional query-parameter rules; `**` rules need `allow_broad: true`; responses with any content or transfer coding, or compressed content, are refused, and the echo scan covers many more encodings and partial tokens; `serve-proxy` answers only its owner (key in the base URL, own Host, same Unix user); each keeper connection runs on its own thread with per-grant and keeper-wide use limits, and resolving counts against the deadline; the approval question says RELEASE or USE ONLY on its first line; SSH certificates default to 2 minutes, `force_command` is available, and `secret fetch-ssh-krl` produces a revocation list; the keeper disables core dumps and is not dumpable; RSA keys under 2048 bits are refused.
- Second review round, design changes: a use returns by default only the status and allow-listed headers; the policy's `response` declares more (`json_fields` with listed plain fields, or `body`, which the question flags as "the agent sees the full reply"); a reply holding the credential or compressed data anywhere is refused whole, never redacted. `serve-proxy` serves a Unix socket in a 0700 directory checked by the kernel (`--tcp` needs a key header from a 0600 file; no key in URLs). With `force_command`, SSH extensions need `allow_extensions_with_command` and are listed in the question. The keeper keeps connections reserved for administrators, caps connections per user and drops clients that send nothing. Method-override headers and body fields are refused; IPv4-translated and multicast addresses refused; a re-stored name keeps its last policy even after retired files are cleaned up; the private ssh-agent is killed as soon as a signature returns.
- **Downgrade warning**: a keeper older than this release ignores use policies and would release use-only secrets. Do not downgrade the keeper while use-only secrets are stored.
- **Deployment note**: Agent-blind use is a trust boundary only when the keeper runs as a different uid than agents and agents cannot sudo/docker to it (e.g. a separate host); on a shared-uid host it prevents accidental exposure only.

## [0.6.2] - 2026-12-07

### Fixed (0.6.2)

- A command run from a directory the process cannot search (a service account below another user's mode-700 home, or a deleted cwd) no longer fails with `Permission denied: '<dir>/.git'`. The upward `.git` walks (config project scope, local-state project root, the keyring-in-checkout check) treat an unreadable directory as holding no `.git` and go on, so the user scope applies.
- `secret enroll-totp` runs on a keeper whose config names its socket (`secret_grants.socket`). It is refused only on a client: a relay is configured, or a socket is configured with no approval `channel`.

### Fixed (0.6.1)

- `credentials approve` / `put` / `remove`: the new manifest generation carries the full UTC timestamp (`YYYYMMDDTHHMMSSZ-<local>-approve`, `YYYYMMDDTHHMMSSZ-remove-<n>`) instead of only the day, so a second approval (or removal) on the same UTC day no longer aborts with "the generation must change". Host-side checks only compare generations for inequality, and the installer's `history/<generation>/` name keeps the new form unchanged; hosts need no update first.

### Added (0.6.0)

- Approval factors for secret grants (`secret_grants.factors`, default `[code, totp]`). An answer must satisfy every factor. `totp` is a 6-digit code from the operator's authenticator app (RFC 6238): `secret enroll-totp` creates the secret on the keeper and shows it once as a QR code, `--confirm CODE` activates it. A step is accepted once and only if newer than every earlier one; five wrong codes in ten minutes lock the factor. The approval answer becomes `OK <code> <authenticator code>`, so reading or forging the operator's mail no longer approves. Other factors plug in as `package.module:factory`.
- `mail` approval channel: the keeper sends the question and reads the answers itself, from a mailbox of its own, over SMTP and IMAP (standard library, provider-neutral, mailbox opened read-only). A reply counts only when threaded by Message-ID to a question the keeper sent, from the operator alone, to the keeper's mailbox, with dkim or dmarc pass and no failure. English and Japanese question texts.
- Approval answers typed on a Japanese keyboard (full-width letters and digits, 「」 brackets, dash look-alikes) are read like their ASCII form.
- `scitex-security[keeper]` extra (`segno`, pure Python): `secret enroll-totp` draws the QR code itself, so the keeper host needs no QR system package; `qrencode` remains the fallback.
- Security review fixes before first release. A relay misconfiguration fails closed: the keeper refuses a `client` name from an account that is not in `relay_users`, and `relay-grants` passes an answer on only when the keeper bound the request to its `--client`. A caller's identity is taken from the transport, never from the request: `relay-grants --client NAME` (fixed per SSH key) is written on every relayed request and grants are bound to it; a local caller is bound to its Unix user. The relay and the keeper pass only request / grant-status / read-granted / revoke-own for clients; storing, replacing and retiring secrets and revoking everything are for administrators on the keeper host (`relay_users`, `admin_users`). A grant records the SHA-256 of the stored ciphertext when asked and is void if it changed; by default it releases once (`max_reads`). Stored ciphertexts must be encrypted to exactly the pinned keys (`recipient_fingerprints`). One open question keeper-wide by default; hourly limits per client. The authenticator locks after ten wrong codes in a day until `enroll-totp --unlock`, and the operator is told. The mail channel runs only with the `totp` factor, ignores `Authentication-Results` unless a trusted server is named, and looks answers up by its own Message-IDs. The command channel needs `trust_command_verified: true`. Secrets are decrypted into memory with a size limit, not into a file. The keeper verifies its audit log at start.
- Remote keeper: `secret relay-grants --socket PATH` (an SSH forced command that carries one request line) and `secret_grants.relay` / `SCITEX_SECURITY_GRANTS_RELAY` on clients.
- Just-in-time secret grants. `secret encrypt --restricted` stores a secret encrypted only to a keeper's key (no host key). `secret request NAME --reason ... --ttl 30m` opens a pending grant and asks the operator one question with a one-time code; a verified reply whose first line is `OK <code>` approves it; `secret read-granted NAME` prints the secret only to the caller that asked, until the grant expires; `secret grant-status`, `secret revoke`, `secret retire`. Nothing is requestable until listed in `secret_grants.allow`; open questions and requests per hour are capped per Unix user.
- `secret serve-grants`: the grant keeper on a Unix socket, to be run as a dedicated account that alone holds the restricted key. The caller's Unix user comes from the kernel (`SO_PEERCRED`). Without a socket the caller is its own keeper (bookkeeping, not a barrier).
- Approval channels as plug-ins (contract version 1: `ask`, `replies`): the built-in `command` channel runs two configured programs; any other channel is named `package.module:factory`.
- Audit log `grants/audit.jsonl`: one hash-chained record per event; never a code or a secret.
- `scitex_security.secret.encrypt(..., recipient_dir=...)` and `recipients(directory=...)`.
- `examples/systemd/scitex-security-grants.service`.

### Added (0.5.0)

- `secret` noun and `scitex_security.secret`: the GPG password store moved in from the `encrypt.sh` / `decrypt.sh` shell tools, which become thin wrappers. `secret encrypt -t NAME.gpg [-f FILE] [--allow-loose-perms]`, `secret decrypt -t TARGET [-y] [-a] [-o FILE | --force-tty]`, `secret list [PATTERN] [-a]`, `secret list-recipients`. Same contract: stdout is the secret only (byte-exact) or the `-o` path, diagnostics on stderr, non-zero exit on failure; no secret on argv; recipient-list encryption verified by packet count and round trip; `.bak` restored on failure. Fallback stores/repos come from `SCITEX_SECURITY_SECRET_FALLBACK_{STORES,REPOS}` or the `secret` config section; nothing fleet-specific is built in.

### Added (0.4.4)

- `credentials check PAYLOAD --value-stdin`: test a value before it is stored (login only; nothing sent).
- `credentials put PAYLOAD --value-stdin`: encrypt a new value (stdin only) to the reference payload's recipients with an exact round trip, then approve it fleet-wide.
- `credentials remove PAYLOAD...`: sign and install the manifest without those entries (new generation; installer delta mode `remove`); provider accounts are not touched.

### Fixed (0.4.3)

- `tidy-history` runs the verifier with the configured `python` (default `/usr/bin/python3`), not a hardcoded path; 0.4.2 was tagged but not published (its release container has no `/usr/bin/python3`).

### Changed (0.4.2)

- Installer: the previous manifest and signature are kept under `<trust_dir>/history/<previous generation>/` (root-owned, 0755), not `/var/backups`; legacy `*.prev-<tag>` files are moved to `history/legacy-<tag>/` on every install.
- `credentials tidy-history [--dry-run]`: the same tidy as a stand-alone run on every host, followed by a reference-payload verification.

### Fixed

- 0.4.1: credentials tests that need real GPG keys skip, with that reason, where no `gpg` binary exists (the release container); the PR matrix still runs them. 0.4.0 was tagged but never published.

### Added

- **`scitex-security credentials`**: audit and rotation of the signed credential store.
  - `status [NAMES] [--hosts] [--json]`: store copy vs installed manifest vs
    committed copy, per host, by hash only.
  - `check PAYLOAD`: login-only test with the verifier-released value (IMAP
    `LOGIN`/`LOGOUT`, SMTP `AUTH`/`QUIT`; nothing sent); prints `OK` /
    `AUTH-FAIL`, never the value.
  - `approve PAYLOAD --ciphertext F --sha256 H`: approve an already-encrypted
    value (pinned hash, reference-recipient and clean-decrypt checks; manifest
    hash replacement plus a new generation; typed `install` or logged `--yes`;
    signed by the pinned issuer; installed on every host with rollback).
  - `rotate`: the `rotate-credential` flow under the group.
  - `migrate-layout --dry-run`: plan for `$SCITEX_SECURITY_HOME/{store,runtime}`.
  - The per-host installer takes a mode (`add` / `replace`) and a reference
    payload; both delta rules are shared with the Python checks.
  - `$SCITEX_SECURITY_HOME` is the user-side root (config chain included).
- **Secret redaction** (`scitex-security redact SOURCE`, `redact_text`,
  `build_redactor`). Detection is gitleaks (`gitleaks stdin`, maintained
  upstream rules; packaged `_redact/gitleaks.toml` with `[extend]
  useDefault = true`, overridable with `--config` or `redact.gitleaks_config`
  in the config chain) together with the exact live values of
  credential-named env vars, whatever their format. Text mode filters a file
  or `-` (stdin) to stdout. `--hook claude-post-tool-use` implements the Claude Code
  PostToolUse contract (`hookSpecificOutput.updatedToolOutput` for Bash
  stdout/stderr). Per-tool adapters let Read/Grep/WebFetch be added later.
  When gitleaks is missing or fails, exact-value redaction still runs and a
  warning is emitted; it never fails open silently. This responds to the
  2026-11-28 incident in which a fine-grained GitHub PAT got past a
  hand-written pattern list.
- **Operator-run credential rotation** (`scitex-security rotate-credential
  PAYLOAD VARS [--dry-run]`), ported from the unversioned controller tool.
  The value comes from a hidden `/dev/tty` prompt only. The work runs in an
  isolated `python -I` worker that reports to the launcher through JSON
  events carrying names, statuses and hashes. The worker proves that only
  the named variables changed in a clean bash, re-encrypts to the same
  recipients, builds the installed manifest plus exactly one entry, and asks
  for a typed `install` confirmation before signing. It then installs on
  every configured host, skipping hosts without the trust dir and reporting
  why, and opens a dotfiles PR. Hosts, controller, issuer fingerprint, paths
  and GitHub-token routing are config (`rotate_credential:`); no fleet facts
  are hardcoded.
- SciTeX config chain loader (`--config` → `$SCITEX_SECURITY_CONFIG` →
  `<project>/.scitex/security/config.yaml` → `~/.scitex/security/config.yaml`);
  new dependency `pyyaml`.

## [0.3.1] — 2026-11-27

First published release of the 0.3 line; contents are those of 0.3.0 below.

### Fixed

- Release pipeline: the tag workflow's `.github/ci` scripts were stale and
  demanded an apptainer shim path the current org runners do not have, so
  every test leg of the v0.3.0 tag failed before building. **0.3.0 was never
  published to PyPI.** Ported the host-agnostic SIF release scripts and
  workflow scitex-notification releases with (apptainer from the shim or
  PATH, job-owned scratch, image verified by the new repo variable
  `SCITEX_CI_SIF_SHA256`).

## [0.3.0] — 2026-11-27

### Added

- **Look-alike domain watch** (`scitex_security.domains`,
  `scitex-security domains {list-candidates,watch}`). Generates typo
  (omission, repetition, transposition, adjacent-key), homoglyph / IDN
  (Cyrillic, Greek, accented Latin, ASCII `rn`/`m` etc., punycode forms),
  TLD-swap, hyphenation and prefix/suffix look-alikes of a domain; probes
  A/AAAA/MX/NS (dnspython), searches Certificate Transparency (crt.sh,
  cached and spaced) and RDAP registration dates (IANA bootstrap, direct to
  each registry). State per domain under `$SCITEX_DIR/security/domains/`;
  only new registrations, new MX records and new certificates raise events,
  the first run is a baseline. `--notify` mails one scitex-notification
  `notice` per run via the `ops` profile, at most once per 6 h per host;
  undelivered events stay pending. Daily systemd user units in
  `examples/systemd/`.
- Optional extra `notify` (`scitex-notification>=0.3.2`).

### Changed

- New runtime dependency `dnspython>=2.4` (pure Python) for MX/NS lookups.
- Package diagnostics use `scitex-logging` instead of stdlib `logging`
  (PS-220); new runtime dependency `scitex-logging>=0.2.1`.
- CI: `ci.yml` is now the canonical org-reusable caller, so it publishes the
  `pytest-matrix / ...` contexts branch protection already requires (the old
  local jobs published unprefixed names, so required checks never arrived).
  `cla.yml` calls the org CLA workflow; the local copy stored signatures on a
  `cla-signatures` branch that does not exist, failing every PR.
- `.scitex/security/runtime/` is ignored, not tracked (PS-234).

### Fixed

- `pyproject.toml` carried a stray `dependencies` key under
  `[tool.scitex-linter]`, which made the scitex-dev linter crash on load.

## [0.2.0] — 2026-06-07 (UNIFIED SURVIVOR per ADR-0002)

This release is the **unified** scitex-security: the GitHub-alerts
checker from 0.1.x **plus** the multi-tool security-audit orchestrator
(bandit + shellcheck + pip-audit) absorbed from `scitex-audit` 0.2.0
per [ADR-0002](https://github.com/ywatanabe1989/scitex-dev/blob/develop/docs/adr/0002-reverse-absorption-direction-scitex-audit-into-scitex-security.md)
(scitex-dev #142, Accepted 2026-06-07).

### Context — direction reversal

ADR-0001 originally absorbed scitex-security INTO scitex-audit
(W1-forward). The W1 wave shipped through scitex-audit 0.2.0 (live on
PyPI) plus dependent merges in scitex-dev (#141) and scitex-python
(#322). Mid-wave, the operator reversed the absorption direction:
"security" is the better unified-package name; "audit" reads as the
narrower / more ambiguous label. ADR-0002 documents the reversal and
its recovery plan. scitex-audit 0.2.0 stays on PyPI as historical
(no yank — yanks break installed callers). The next `scitex-audit`
release (0.3.0) becomes a thin deprecated shim of this package.

### Added

- **Multi-tool security-audit orchestrator** — `scitex_security.audit(
  path, checks, output_file) → dict`. Discovers and runs bandit
  (Python), shellcheck (shell), pip-audit (deps), and the GitHub
  alerts checker. Skips checks whose backing tool isn't installed.
  Verbatim port of `scitex_audit._runner.audit` from 0.2.0.
- New internal modules `_bandit`, `_shellcheck`, `_pip_audit`,
  `_format`, `_runner`, `_github_runner` — ported from scitex-audit
  0.2.0 (renamed `_github` → `_github_runner` to avoid colliding with
  the public `github.py`).
- CLI restructured per the noun-verb catalog (lead-approved 2026-06-07):
  - `scitex-security check [PATH]` — intransitive full multi-tool sweep.
  - `scitex-security github check [REPO]` — GH-alerts subset (was the
    top-level `scitex-security check REPO` in 0.1.x).
  - `scitex-security github show-latest` — print the most recent saved
    GH-alerts report (was the top-level `scitex-security show-latest`).
- Auto **reverse-migration** of `~/.scitex/audit/github-alerts/` →
  `~/.scitex/security/runtime/` on first import after upgrade. Users
  who ran scitex-audit 0.2.0 get their data automatically moved back
  to the canonical scitex-security location. Symlink-preferred,
  move-fallback, marker-gated, never raises.

### Changed

- `pyproject.toml`:
  - `version` 0.1.4 → 0.2.0.
  - Description updated to reflect the unified scope.
  - `requires-python` bumped 3.9 → 3.10 (matches the scitex-audit
    0.2.0 baseline we absorbed).

### Migration

- **From scitex-audit 0.2.0 callers:** switch
  `from scitex_audit import audit` →
  `from scitex_security import audit`. Same signature, same return
  shape. `from scitex_audit.github import …` → `from scitex_security
  import …` (or `scitex_security.github.…`).
- **CLI:** `scitex-audit check` → `scitex-security check` (same
  intransitive multi-tool semantics). `scitex-audit github check`
  → `scitex-security github check` (same noun-verb shape).
- **Data dir:** `~/.scitex/audit/github-alerts/` auto-symlinks to
  `~/.scitex/security/runtime/` on first import — no manual step.

### Reference

- ADR-0002 (this absorption direction): `scitex-dev` docs/adr/0002-…md
  (PR ywatanabe1989/scitex-dev#142).
- ADR-0001 (the now-superseded forward direction): same dir, 0001-…md.
- scitex-audit 0.2.0 (the historical artifact this release supersedes):
  https://pypi.org/project/scitex-audit/0.2.0/

## [0.1.2]

- Initial CHANGELOG entry — see git log for prior history.
