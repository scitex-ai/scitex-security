---
description: "[TOPIC] Waiting for a grant (`secret grant-wait`, `request --wait`) [DETAILS] Block until the operator answers, exit with the outcome, pick the grant up at once."
tags: [scitex-security-grant-wait]
---

# Waiting for a grant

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
