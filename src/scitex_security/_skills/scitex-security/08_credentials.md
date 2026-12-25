---
description: |
  [TOPIC] Credentials: audit (status, check) and changes (add, approve, put, remove, rotate, install-bundle)
  [DETAILS] `scitex-security credentials`: status = store vs signed manifest vs committed copy by hash; check = login-only test (IMAP LOGIN/LOGOUT, SMTP AUTH/QUIT) printing OK/AUTH-FAIL; approve = sign a hash replacement for an already-encrypted payload and install it fleet-wide; add = the same for a NEW payload, always with the word typed on a terminal; put = a new value from stdin; remove = drop entries; install-bundle = send a kept signed bundle to the hosts that miss it; rotate = type a new value for a shell payload; migrate-layout = plan for $SCITEX_SECURITY_HOME/{store,runtime}.
tags: [scitex-security-credentials]
---

# Credentials: audit and changes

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
| `credentials add PAYLOAD --ciphertext F --sha256 H [--kind K] [--dry-run]` | add a NEW already-encrypted payload: one new entry + generation bump; `install` typed on a terminal always (no `--yes`, no pipe); controller only | trust manifest on every host |
| `credentials put PAYLOAD... [--reference R] [--without HOST] [--no-check] [--dry-run]` | type new values (hidden, twice), test each at the mail server, type `install` once for the list | trust manifest on every host |
| `credentials put PAYLOAD --value-stdin [--dry-run] [--yes]` | the same for ONE value from stdin, not tested | trust manifest on every host |
| `credentials remove PAYLOAD... [--dry-run] [--yes]` | drop entries from the signed manifest (provider accounts untouched) | trust manifest on every host |
| `credentials install-bundle DIR [--dry-run] [--yes]` | after a failed host: send the kept, already signed bundle to the hosts that miss it | trust manifest on those hosts |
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
the entry's kind is approvable (default `email_value` or `secret_value`; never
`shell_config`); the candidate differs from the installed manifest only in
that hash plus a new `generation`. Each host re-checks the same rule,
backs up its manifest into `history/<previous generation>/`, installs, and
rolls back if the new or the reference payload does not verify. Decisions
(typed `install` or `--yes`) go to a 0600 log with names and hashes only.
Then commit the ciphertext in a PR.

The word is read from the terminal (`/dev/tty`), never from stdin: without
a terminal use `--yes`, which is logged as `--yes`. The installed manifest
is the base of every change, so its signature by the pinned issuer is
checked first.

## Add (a new payload)

For a new consumer: `approve` and `put` only change existing entries.

```bash
scitex-security credentials add backup-repo.gpg \
    --ciphertext ./backup-repo.gpg --sha256 <64 hex> --dry-run
scitex-security credentials add backup-repo.gpg \
    --ciphertext ./backup-repo.gpg --sha256 <64 hex>      # type: install
```

The checks of `approve`, and in addition:

- a plain `*.gpg` name that is not in the manifest, in upper or lower
  case, and is not a shell payload name (`bash-config-<24 hex>.gpg`);
- `--kind` is one of `approvable_kinds` (default `secret_value`), so that
  `approve` and `remove` work on the entry later;
- exactly one new entry plus a new `generation`, re-checked by each host;
- a host with a different file or an override of that name refuses;
- `install` must be typed on a terminal. There is no `--yes`, and piped
  input is refused.

## New values for several mailboxes

```bash
scitex-security credentials put owner@example.org.gpg info@example.org.gpg
```

- Before anything is asked, every host must answer and hold the
  controller's manifest.
- `--without HOST` leaves out a laptop that is switched off. Bring it up to
  date later: one `install-bundle` per entry, oldest first.
- Each value is typed twice and tested once (IMAP login and logout). A
  refused value is asked for again. After two refusals in the run nothing
  more is tested, because a provider may lock the address; the values
  accepted so far can still be installed.
- `install` is typed once. Then each entry gets its own signed manifest.
  The first host that fails stops the run, and the entries not started are
  named.
- Ctrl-C or a closed window does not stop the installation half way.
- At the end one directory holds the new encrypted files, for one PR.
- Exit 0: all installed. 1: one was left out, or a host failed. 2: nothing
  signed.
- The configured reference payload cannot approve itself: put it with
  `--reference OTHER`, in a run of its own.
- The new ciphertext reaches the hosts' stores with the dotfiles PR. Until
  a host has pulled it, its verifier refuses these entries.

## When a host fails

The controller is installed first; unless it passes (also when it is
skipped), no other host is tried. A host on which the change fails goes back
to its previous manifest and signature. The command exits 1, lists which
manifest each host has, keeps the signed bundle and prints the command that
finishes the work:

```bash
scitex-security credentials install-bundle <bundle directory> --dry-run   # who misses it
scitex-security credentials install-bundle <bundle directory>
```

It sends the same manifest and signature; nothing is signed again. Only a
host with the manifest the bundle was built on, or with an interrupted
install of it, gets the bundle. A host that has it already is only verified
again: if the new or the reference payload does not verify there now, the
command exits 1 and nothing changes on that host. So it can be repeated
until it exits 0. When several bundles were missed, send them in the order
they were made. `--yes` is refused for a bundle with a new entry (`add`,
`rotate`).

- Hosts only move forward: a host refuses a manifest it has had before,
  and one whose `generation` time is not later than the installed one's (a
  rotation keeps the generation). To go back to an earlier value, `approve`
  it again.
- The time of a new generation is the controller's clock, or one second
  after the installed generation if that is later. Hosts compare only the
  times in the manifests, never their own clocks.
- The directory must be yours, not writable by others, and hold regular
  files. It is only read; the hosts get a checked private copy.
- After a failed `add`, a host without the entry also accepts the
  `remove` of that entry, so `remove` brings all hosts in line. A host that
  was down during that `remove` comes into line with the next change;
  `install-bundle` does not send it the `remove`.
- A manifest signed by an earlier issuer is no base for a change:
  `install-bundle` cannot help there. The administrator signs the installed
  manifest again with the pinned issuer first.

## Configuration

Section `rotate_credential` of the config chain (`--config`,
`$SCITEX_SECURITY_CONFIG`, `$SCITEX_SECURITY_HOME/config.yaml`): `controller`, `hosts`,
`issuer_fingerprint`, `github.dotfiles_repo` (required), plus
`reference_payload` (required for add, approve, put, remove,
install-bundle and tidy-history), `approvable_kinds` (default
`[email_value, secret_value]`; a configured list replaces it),
`decision_log`, `payload_dir`, `trust_dir`, `verifier`. Section
`credentials_check`: `imap_host`, `imap_port`, `smtp_host`, `smtp_port`.

All these commands refuse a **project** config
(`<project>/.scitex/security/config.yaml`) that sets `issuer_fingerprint`, `trust_dir`, `signing_home`, `verifier`, `gpgv` or
`python`: keep them in the user's file, or name the file with `--config`
or `$SCITEX_SECURITY_CONFIG`.

## Layout

One user-side root, `$SCITEX_SECURITY_HOME` (else `$SCITEX_DIR/security`,
else `~/.scitex/security`), holding `config.yaml`, `store/` (ciphertext,
per machine, not committed) and `runtime/` (logs, receipts). The trust
anchor stays root-owned under `/etc` and `/opt`; `<root>/trust` is a
symlink to it for searchability (created by the installer, shown by
`status`). `migrate-layout --dry-run`
maps the current locations onto it and moves nothing.
