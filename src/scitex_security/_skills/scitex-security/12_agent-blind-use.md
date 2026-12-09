---
description: |
  [TOPIC] Agent-blind credential use: the keeper uses a secret, the agent never receives it
  [DETAILS] Storing a use-only restricted secret with its use policy (`secret encrypt --restricted --policy FILE`): an HTTP API key behind the key-injecting proxy (`secret exec-http`, `secret serve-proxy`, upstream + allow-list) or an SSH CA behind short-lived certificates (leaf 13); what the approval mail says; keeper settings; reading the audit log; what is and is not protected.
tags: [scitex-security-agent-blind-use]
---

# Agent-blind use: use a credential without holding it

A restricted secret (see [10_secret-grants.md](10_secret-grants.md)) can be
stored with a **use policy**. The keeper then does the sensitive step itself:

| Kind | The keeper | The agent gets |
|---|---|---|
| `http` | adds the credential header and forwards ONE request to the ONE upstream in the policy, over verified TLS | the status and a few headers; a declared part of the body only if the policy says so |
| `ssh_cert` | signs the agent's throwaway public key with the CA key it holds | a certificate for the policy's principals, valid minutes, never past the grant |

Each use needs an approved grant (request, the operator's `OK <code>
<6 digits>`, expiry), exactly like a release, and each use is audited.
A secret with a use policy is **use only** by default: `read-granted` is
refused by the keeper. `release: grant` in the policy allows both, and the
approval question then says RELEASE.

## For the operator: storing a use-only secret

On the keeper host, as an administrator (storing is admin-only):

```yaml
# cf-dns.yaml -- an HTTP API key
http:
  upstream: https://api.cloudflare.com/client/v4    # https, one exact host name
  header: "Authorization: Bearer {secret}"          # or e.g. "X-Auth-Key: {secret}"
  allow:                                            # METHOD /path, below the upstream
    - GET /zones ?name,page                         # only these query parameters
    - GET /zones/*                                  # * = one path segment
    - PATCH /zones/*/dns_records/*
  response:                                         # what the agent gets back
    mode: json_fields                               # status (default) | json_fields | body
    fields: [success, result.id, result.name]
# release: never                                    # the default when a use is declared
```

```bash
scitex-security secret encrypt --restricted -t cf-dns.gpg -f token.txt --policy cf-dns.yaml
```

**What the agent gets back is declared, not guessed.** No search for the
credential in an arbitrary reply can be complete (it can be compressed,
encoded or transformed), so by default a use returns only the status code
and a few allow-listed headers:

| `response.mode` | The agent gets | The question says |
|---|---|---|
| `status` (default) | status code and allow-listed headers | "only the status code and a few headers" |
| `json_fields` | only the listed fields of a JSON reply (dotted paths; plain values only) | "only the JSON fields ..." |
| `body` | the whole reply | "THE AGENT SEES THE FULL REPLY" |

Whatever is returned is still scanned as a backstop; a reply holding the
credential in a known form, or compressed data anywhere, is refused as a
whole (nothing is "redacted", which would tell the agent what matched).

**Choosing the allow-list is the other control.** Never allow an endpoint
that:

- reflects the request (debug, echo or "whoami" endpoints, webhook testers,
  request logs, error pages that dump headers);
- returns or mints credentials (token, key, session or OAuth endpoints):
  whatever such an endpoint returns is the agent's;
- changes who can use the account (members, roles, API key settings).

A final `**` reaches every path below it and must be declared with
`allow_broad: true`; the approval question then starts the allowed use with
BROAD. Prefer exact paths and `*`.

An SSH certificate authority is stored the same way with an `ssh_cert`
policy: see [13_agent-blind-ssh.md](13_agent-blind-ssh.md).

Rules the keeper checks when storing: the upstream is `https://` with one
exact host name (no wildcard, address, numeric-looking name, user info or
query); allow rules are plain literal segments, `*`, or a final `**` with
`allow_broad`; `pass_headers` cannot name the keeper's own headers (`Host`,
`Authorization`, `Transfer-Encoding`, ...); the value must be usable as a
header (printable, no spaces, at least 8 characters) or a working OpenSSH
private key. Changing the policy means storing again with `--replace`; that
revokes every live grant on the secret, and a grant also becomes void if the
policy file changes under it. Replacing a value without `--policy`, or
storing a retired name again without it, keeps the last policy.

## What the approval mail says

```
1. USE ONLY: let agent agent-a use secret 'cf-dns' for 30m? The value is never released to it.
   A) approve: reply "OK K7Q2-M9XD 123456" on the first line ...
   B) deny: reply "NO", or do not answer
   -> recommend: B

allowed use (set when the secret was stored): HTTPS to https://api.cloudflare.com/client/v4
only: GET /zones ?name,page, GET /zones/*, PATCH /zones/*/dns_records/*; the agent gets only the JSON
fields success, result.id, result.name; the agent never receives the value
reason given by the agent: update the staging A record
```

With `release: grant` the first line reads `RELEASE secret ... The agent
receives the value`. The "allowed use" line comes from the stored policy, not
from the agent.

## For agents

```bash
scitex-security secret request cf-dns --reason "update the staging A record" --ttl 30m
scitex-security secret exec-http cf-dns GET '/zones?name=example.org'
scitex-security secret exec-http cf-dns PATCH /zones/Z1/dns_records/R1 -H 'Content-Type: application/json' --data-file rec.json
scitex-security secret serve-proxy cf-dns &      # prints a Unix socket path
scitex-security secret login-ssh deploy-staging -- deploy@staging.example.org uptime
scitex-security secret sign-ssh-key deploy-staging ~/.ssh/tmp.pub > ~/.ssh/tmp-cert.pub
```

`serve-proxy` listens on a Unix socket in a new 0700 directory and answers
only your own Unix user, as the kernel reports it (`curl --unix-socket PATH
http://local/zones`). For clients that need a TCP URL, `--tcp` binds
127.0.0.1 on a random port and prints the URL and a 0600 key file; each
request must carry that file as a header (`curl -H @FILE ...`). Never put
the key on a command line or in a URL.

```python
from scitex_security.secret import use, NoGrantError

use.request("cf-dns", reason="update the staging A record", ttl="30m")
r = use.http("cf-dns", "GET", "/zones", query="name=example.org")   # HttpResponse
use.ssh("deploy-staging", ["deploy@staging.example.org", "uptime"])
```

Without an approved grant every use exits 3 (`NoGrantError` in Python) with the
`secret request` line to run.

## Keeper settings (`secret_grants` in the keeper's config)

| Key | Default | Meaning |
|---|---|---|
| `upstream_ca_file` | system CAs | trust only this CA bundle for upstreams |
| `upstream_private_ok` | none | CIDRs an upstream may resolve to although not public (otherwise loopback, private, link-local, NAT64, 6to4, Teredo... are refused) |
| `http_timeout` | `20s` | one deadline for resolving, connecting and reading |
| `http_max_request_bytes` | 1 MiB | request body limit |
| `http_max_response_bytes` | 4 MiB | response limit; larger responses are refused, never cut |
| `max_concurrent_uses` | 4 | uses running at once; one per caller and secret |

Each connection is answered on its own thread, so a slow upstream delays only
its own caller; status, revoke and administration stay answered. Memory is
bounded by about `max_concurrent_uses` times twice the response limit.

## Reading the audit

On the keeper host, an administrator can export up to 100 recent verified
events. The results include the audit size and newest events first. The
command checks the audit chain before returning the fields used by an
operator view.

```bash
scitex-security secret grant-history --limit 50
```

Serve a copy of this projection with operator authentication if a dashboard
needs it. The dashboard can run outside the keeper and needs access only
to the projection. The keeper's relay accounts cannot request this export.

```bash
sudo -u scitex-grants jq -c 'select(.event=="used" or .event=="use-refused" or .event=="use-failed")' \
  /var/lib/scitex-grants/.scitex/security/grants/audit.jsonl
```

`used` records carry who (`by_agent`, `by_host` = relay client), which secret
and grant, `op`, and for HTTP `method`, `host`, `path`, `query_names` (the
parameter names only), `status`, `bytes_out`, `bytes_in`, `response_mode`,
`ms`; for SSH `principals`, `valid_s`, `serial`, `key_type`. Never headers,
bodies, query values or the secret. Every failed use has a `use-failed`
record.

## What is protected, and what is not

Closed, each with a test in `tests/scitex_security/secret/test__use_*.py`
and `test__grant_use.py`: the agent choosing the host, scheme or port; paths
an upstream could read differently (`;` parameters, encoded `%`, dot
segments, non-ASCII or encoded separators: refused, and the one canonical
form is what is sent); CR/LF and other control characters; method-override
headers and query parameters; agent-supplied framing and auth headers; plain
HTTP; wildcard, address, numeric or user-info upstreams; DNS rebinding and
global-looking internal addresses; unverified or misnamed certificates;
redirects (never followed); compressed or transfer-coded replies and
compressed data anywhere in a returned body (refused); the token in returned
headers or bodies in many encodings (refused, never redacted); `Set-Cookie`;
oversized or slow responses; one caller, or idle connections, stalling the
keeper or locking out the operator; another local user using the local
proxy; SSH certificates for other principals, after the
grant, with forwarding or commands the policy does not allow, for weak or
mislabelled keys; the CA key outliving a killed keeper in a stray agent;
core dumps of the keeper.

Not protected: while the grant lives the agent can do whatever the allowed
paths, commands or principals permit; with `response: {mode: body}`, a
provider that transforms the token (hashes it, shows part of it, encrypts
it) is not detected; an SSH
certificate issued before a revoke works until it expires unless targets
load the revocation list; root on the keeper host holds every secret.

**Downgrade warning:** a keeper older than 0.7 ignores use policies and would
release use-only secrets through `read-granted`. Never downgrade the keeper
while use-only secrets are stored.

## Optional operator dashboard

Install the package with the `all` extra. Add `scitex_security._django` to
Django `INSTALLED_APPS` and include `scitex_security._django.urls` at an
operator path. Enable Django's authentication and session middleware and
the app-directories template loader. The HTML view and `api/history/`
require an active superuser. Both responses disable caching.

Set `SCITEX_SECURITY_KEEPER_HISTORY_FILE` to a verified projection from
`secret grant-history`. Have the trusted exporter replace the file
atomically and grant the web process read-only access to that file. Keep
the Keeper socket, raw audit log, and private credentials outside the
web process's permissions. Establish an authenticated transfer between
hosts if the exporter and viewer run on separate hosts.
