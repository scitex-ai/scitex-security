---
description: |
  [TOPIC] Password store (`secret` noun)
  [DETAILS] `scitex-security secret encrypt|decrypt|list|list-recipients` and `scitex_security.secret`: a GPG store encrypted to every recipient host, byte-exact decryption, the stdout/stderr/exit contract, store and recipient resolution, `-o FILE` safety, fuzzy "did you mean" hints, verification and `.bak` restore.
tags: [scitex-security-password-store]
---

# Password store (`secret`)

One GPG store, encrypted to a **recipient list** (every host's public key):
any host opens its copy with the key it generated in place, which never
leaves it. This is the single source of truth that the old `encrypt.sh` /
`decrypt.sh` shell tools now wrap.

```bash
printf '%s' "$X" | scitex-security secret encrypt -t service.gpg   # stdin (preferred)
scitex-security secret encrypt -t service.gpg -f ~/.private/value   # file must be chmod 600
scitex-security secret encrypt -t service.gpg                       # hidden prompt on a TTY
PW="$(scitex-security secret decrypt -t service.gpg)"               # byte-exact
scitex-security secret decrypt -t service -o ~/.private/s           # fresh 0600 file
scitex-security secret list [PATTERN] [-a]                          # listing on stderr
scitex-security secret list-recipients                              # host + fingerprint
```

```python
from scitex_security.secret import encrypt, decrypt, list_targets, recipients

encrypt("service.gpg", b"dummy-value")      # path, bytes, binary stream, or None (stdin)
decrypt("service.gpg")                      # -> exact bytes
decrypt("service.gpg", out="/private/dir/s")  # -> Path (0600, never overwrites)
```

## Contract

| Channel | Carries |
|---|---|
| stdout | the secret, byte-exact (no newline added, none trimmed); with `-o` only the path |
| stderr | every diagnostic, coloured only on a TTY |
| exit | 0 only on success; 1 failure / refusal / miss; 2 usage error |

- **No secret on argv, ever**: no `-p` (refused, exit 2); gpg reads and writes files.
  Plaintext is staged in a 0600 file inside a private temp dir and shredded.
- **TTY refusal**: printing to a terminal is refused unless `--force-tty`.
- **`-o FILE`**: created via `mkstemp` + hard link (never overwrites, never follows a
  planted symlink); refused in a group/world-writable or foreign-owned dir. stderr
  then carries `Remove when done / 使用後に削除: shred -u -- <bash %q path>`.
- **Targets** are bare filenames; `.gpg` to encrypt (`.ssl` is legacy, decrypt only).
- **Misses** print "did you mean"; a fuzzy match is used only with `-y` and only when
  exactly one target contains the query. `bash-config-*`/`bash-archive-*` are hidden
  from listings and suggestions unless `-a`.
- **Size cap** 8 MiB on both paths.

## Resolution

- Store: `$PW_DIR` (EXCLUSIVE, never fallen back from) → `~/.pw` → fallback stores
  (`$SCITEX_SECURITY_SECRET_FALLBACK_STORES`, `os.pathsep`-separated, or config
  `secret.fallback_stores`). A target is read from the first store that contains it.
- Recipients: `$PW_REPO` (exclusive) → `~/.dotfiles` → fallback repos
  (`$SCITEX_SECURITY_SECRET_FALLBACK_REPOS` / `secret.fallback_repos`);
  `<repo>/src/.gnupg.d/<host>/fingerprint` (40-64 hex, deduplicated; zero is refused)
  plus `public.asc`, imported before encrypting. `PW_GPG` picks the gpg binary.

## Verification (encrypt)

`--trust-model always --armor` to every recipient, then (1) one pubkey-enc packet per
recipient, and (2) a byte round trip when this host holds a recipient secret key
(3 attempts). A host that is not a recipient reports `COULD-NOT-ROUND-TRIP` instead of
deleting a good ciphertext. The previous ciphertext is kept as `NAME.gpg.bak` and put
back on any failure; a new entry that fails verification is removed.
