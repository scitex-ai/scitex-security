---
description: |
  [TOPIC] Agent-blind credential use: the keeper uses a secret, the agent never receives it
  [DETAILS] Storing a use-only restricted secret with its use policy (`secret encrypt --restricted --policy FILE`): an HTTP API key behind the key-injecting proxy (`secret exec-http`, `secret serve-proxy`, upstream + allow-list) or an SSH CA behind short-lived certificates (`secret login-ssh`, `secret sign-ssh-key`, principals + validity); what the approval mail says; keeper settings; reading the audit log; what is and is not protected.
tags: [scitex-security-agent-blind-use]
---

# Agent-blind use: use a credential without holding it

A restricted secret (see [10_secret-grants.md](10_secret-grants.md)) can be
stored with a **use policy**. The keeper then does the sensitive step itself:

| Kind | The keeper | The agent gets |
|---|---|---|
| `http` | adds the credential header and forwards ONE request to the ONE upstream in the policy, over verified TLS | the response, with every copy of the credential removed |
| `ssh_cert` | signs the agent's throwaway public key with the CA key it holds | a certificate for the policy's principals, valid minutes, never past the grant |

Each use needs an approved grant (request, the operator's `OK <code>
<6 digits>`, expiry), exactly like a release, and each use is audited.
A secret with a use policy is **use only** by default: `read-granted` is
refused by the keeper. `release: grant` in the policy allows both.

## For the operator: storing a use-only secret

On the keeper host, as an administrator (storing is admin-only):

```yaml
# cf-dns.yaml -- an HTTP API key
http:
  upstream: https://api.cloudflare.com/client/v4    # https, one exact host
  header: "Authorization: Bearer {secret}"          # or e.g. "X-Auth-Key: {secret}"
  allow:                                            # METHOD /path, below the upstream
    - GET /zones
    - GET /zones/*                                  # * = one path segment
    - PATCH /zones/*/dns_records/*
# release: never                                    # the default when a use is declared
```

```bash
scitex-security secret encrypt --restricted -t cf-dns.gpg -f token.txt --policy cf-dns.yaml
```

```yaml
# deploy-staging.yaml -- an SSH certificate authority
ssh_cert:
  principals: [deploy@staging]     # what the targets' AuthorizedPrincipalsFile lists
  validity: 5m                     # at most 1h; never past the grant
  extensions: []                   # permit-pty, permit-port-forwarding, ... only if listed
  source_addresses: []             # optional CIDRs the certificate is valid from
```

```bash
ssh-keygen -t ed25519 -N '' -C deploy-ca -f ca          # once, on the keeper
scitex-security secret encrypt --restricted -t deploy-staging.gpg -f ca --policy deploy-staging.yaml
shred -u ca                                             # the keeper's store holds it now
```

The store command prints the CA public key. On each target, once:

```
# /etc/ssh/sshd_config.d/50-scitex-ca.conf
TrustedUserCAKeys /etc/ssh/scitex-user-ca.pub
AuthorizedPrincipalsFile /etc/ssh/principals/%u     # e.g. /etc/ssh/principals/deploy: deploy@staging
```

Rules the keeper checks when storing (each closes a way to send the credential
elsewhere): the upstream is `https://` with one exact host name (no wildcard,
address, user info or query); allow rules are literal segments, `*` (one
segment) or a final `**` (the rest); the value must be usable as a header
(printable, no spaces, at least 8 characters) or a working OpenSSH private
key. Changing the policy means storing again with `--replace`; that revokes
every live grant on the secret, and a grant also becomes void if the policy
file changes under it.

Allow only paths that do not mint new credentials (token, session or key
creation endpoints): whatever such a path returns is the agent's.

## What the approval mail says

```
1. Let agent agent-a use secret 'cf-dns' for 30m, without receiving it?
   A) approve: reply "OK K7Q2-M9XD 123456" on the first line ...
   B) deny: reply "NO", or do not answer
   -> recommend: B

allowed use (set when the secret was stored): HTTPS to https://api.cloudflare.com/client/v4
only: GET /zones, GET /zones/*, PATCH /zones/*/dns_records/*; the agent never receives the value
reason given by the agent: update the staging A record
```

The "allowed use" line comes from the stored policy, not from the agent.

## For agents

```bash
scitex-security secret request cf-dns --reason "update the staging A record" --ttl 30m
scitex-security secret exec-http cf-dns GET '/zones?name=example.org'
scitex-security secret exec-http cf-dns PATCH /zones/Z1/dns_records/R1 -H 'Content-Type: application/json' --data-file rec.json
scitex-security secret serve-proxy cf-dns --port 8787 &     # SDK base URL; dummy API key
scitex-security secret login-ssh deploy-staging -- deploy@staging.example.org uptime
scitex-security secret sign-ssh-key deploy-staging ~/.ssh/tmp.pub > ~/.ssh/tmp-cert.pub
```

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
| `upstream_private_ok` | none | CIDRs an upstream may resolve to although not public (otherwise loopback, private, link-local... are refused) |
| `http_timeout` | `20s` | one deadline for the whole upstream exchange |
| `http_max_request_bytes` | 1 MiB | request body limit |
| `http_max_response_bytes` | 4 MiB | response limit; larger responses are refused, never cut |

The keeper answers one request at a time, so a slow upstream delays others by
at most `http_timeout`. A request needs about twice the response size in memory.

## Reading the audit

```bash
sudo -u scitex-grants jq -c 'select(.event=="used" or .event=="use-refused" or .event=="use-failed")' \
  /var/lib/scitex-grants/.scitex/security/grants/audit.jsonl
```

`used` records carry who (`by_agent`, `by_host` = relay client), which secret
and grant, `op`, and for HTTP `method`, `host`, `path` (never the query),
`status`, `bytes_out`, `bytes_in`, `echoes_removed`, `ms`; for SSH
`principals`, `valid_s`, `serial`, `key_type`. Never headers, bodies or the
secret. Targets' sshd logs name the grant id in the certificate's key id.

## What is protected, and what is not

Closed, each with a test in `tests/scitex_security/secret/test__use_*.py`:
the agent choosing the host, scheme or port; absolute-form, `//host` and
`@` paths; CR/LF and other control characters in paths, queries and headers;
agent-supplied `Host`, `Authorization`, `Transfer-Encoding` and forwarding
headers; plain HTTP; wildcard, address or user-info upstreams; DNS rebinding
(resolved once, every address must be public, connection made to the checked
address); unverified or misnamed certificates; redirects (never followed);
echoes of the token in bodies, error pages and headers (raw, URL-encoded,
JSON-escaped and base64 copies removed; `Set-Cookie` dropped); compressed
bodies; oversized or slow responses; certificates for other principals,
after the grant, with forwarding the policy does not list, or for a key the
agent did not send.

Not protected: while the grant lives the agent can do whatever the allowed
paths or principals permit; an upstream that transforms the token (hashes it,
shows part of it) is not detected; root on the keeper host holds every
secret.
