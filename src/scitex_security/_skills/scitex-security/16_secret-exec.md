---
description: "[TOPIC] Using a borrowed secret (`secret exec`), fail-loud refusals, `keeper configure` [DETAILS] THE way an agent uses a granted secret: one command that reuses or asks for a grant, waits, and runs the tool with the value in its environment; the GitHub recipe; what the operator and the agent are told when an answer does not count; tuning the keeper's lending limits."
tags: [scitex-security-secret-exec]
---

# Using a borrowed secret: `secret exec`

**Do not write a script around `request` / `read-granted`.** One command does
it all, and says loudly what is wrong when something is:

```bash
scitex-security secret exec NAME [--env VAR ...] [--ttl 2h] [--reason TEXT] -- CMD ARGS...
```

1. Your live grant for NAME is reused (approved: at once, no new approval;
   pending: it waits). Without one it asks the operator (`--reason` is
   then required) and waits, printing every refused answer as soon as the
   keeper has read it.
2. It reads the value and runs CMD with it in the variable(s): `github-*`
   names fill `GH_TOKEN` and `GITHUB_TOKEN`; any other name needs `--env`.
3. It exits with CMD's exit status. A keeper or grant failure exits
   non-zero with the reason before CMD runs (grant-wait's codes: 3 denied,
   4 expired, 5 revoked/failed, 6 `--timeout`; 2 usage, e.g. no `--reason`).
   The value is never printed.

CMD is resolved to an absolute path first. If that file is a script (`#!`:
a wrapper or shim), a WARNING names it: a wrapper may replace the variable.
`--real-binary PATH` runs PATH instead. `--dry-run` says what would happen
and asks, reads and runs nothing.

## GitHub via the keeper

```bash
scitex-security secret exec github-admin-20261222-to-20271222 \
  --reason "create the scitex-ai/demo repository for the release" \
  -- gh repo create scitex-ai/demo --private
```

A `gh` wrapper or shim earlier in `PATH` must not replace `GH_TOKEN` (one did
on 2026-12-22 and burnt an approved grant). If exec warns that `gh` is a
script, run the real binary: `--real-binary /usr/bin/gh` (or
`/usr/local/bin/gh`).

## Fail loud: what each side is told

**The operator.** When his VERIFIED reply approves nothing — a wrong, stale
or already used authenticator code, a reply to another request's mail, a
locked authenticator, a first line that is neither six digits nor NO, or an
answer after the request lapsed — the keeper mails him ONE notice in the
thread of his reply, e.g.

```
承認できませんでした：認証アプリの 6 桁が違うか、古すぎます（5 分以上前の数字）。
新しい 6 桁だけをこのメールに返信してください（12/22 18:32 JST まで有効）。
```

At most one per grant per 5 minutes; his digits are never repeated. While the
grant is open, new six digits in reply to that notice approve it (the
notice's Message-ID is kept on the grant). Unverified replies get no notice.
Times are in `channel_options.timezone` (default `Asia/Tokyo`).

**The agent.** Every outcome is a note on the grant (`notes`, `last_refusal`
in `grant-status --json`; `[refused: …]` in the table), kept after a revoke.
`grant-wait`, `request --wait` and `exec` print each note as it appears. A
refused request is an error naming the reason and what to do instead.

## Keeper: `keeper configure`

Defaults since 2026-12-22 (the operator's decision): `max_reads 0` (any
number until expiry), `default_ttl 2h`, `max_ttl 8h` (ceiling 24h),
`max_requests_per_hour 20`. A value in the keeper's config wins, so a
deployment that pins the old strict values keeps them until changed:

```bash
scitex-security keeper configure                                   # values, config or default
sudo scitex-security keeper configure --set max_reads=0 --set max_ttl=8h --set max_requests_per_hour=20
scitex-security keeper configure --set default_ttl=2h --dry-run     # show, write nothing
```

Tunable: `max_reads`, `default_ttl`, `max_ttl`, `max_requests_per_hour`,
`approval_window`, `totp_max_age`. Other keys are kept; the file is replaced
atomically with its mode and owner (previous text in `config.yaml.prev`); as
root the unit is restarted and checked, otherwise the restart command is
printed. Approval, the authenticator, allow/deny, one live grant per caller
and secret, and one open question are not tunable here.
