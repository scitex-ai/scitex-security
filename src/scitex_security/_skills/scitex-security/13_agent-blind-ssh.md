---
description: |
  [TOPIC] Agent-blind SSH: short-lived certificates signed by the keeper
  [DETAILS] Storing an SSH CA as a use-only restricted secret (`ssh_cert` policy: principals, validity, force_command, extensions, source addresses), the target sshd setup, `secret login-ssh` / `secret sign-ssh-key`, and revoking access with the keeper's revocation list (`secret fetch-ssh-krl`, `RevokedKeys`).
tags: [scitex-security-agent-blind-ssh]
---

# Agent-blind SSH: short-lived certificates

The general rules (grants, approval, audit, what is protected) are in
[12_agent-blind-use.md](12_agent-blind-use.md). Here: the SSH
certificate authority.

## Storing the CA (operator, on the keeper)

```yaml
# deploy-staging.yaml -- an SSH certificate authority
ssh_cert:
  principals: [deploy@staging]     # what the targets' AuthorizedPrincipalsFile lists
  validity: 2m                     # the default; at most 1h; never past the grant
  force_command: /usr/local/bin/deploy-staging   # optional: the ONLY command allowed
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
RevokedKeys /etc/ssh/scitex-revoked.krl             # see "Revoking SSH access"
```

Without `force_command` a certificate allows **any command** as the
principal's account; the approval question says so. With `force_command`,
extensions are refused (a tunnel or `~/.ssh/rc` would do more than the
command) unless the policy also sets `allow_extensions_with_command: true`;
the question then lists each one ("ALSO allows port forwarding ...").

## Revoking SSH access

`secret revoke` stops NEW certificates at once. A certificate already issued
keeps working until it expires (at most its validity, 2 minutes by default)
unless the targets load the keeper's revocation list:

```bash
scitex-security secret fetch-ssh-krl deploy-staging > scitex-revoked.krl   # on the keeper
# copy it to /etc/ssh/scitex-revoked.krl on each target (sshd reads it at every login)
```

The list holds the serials of every certificate issued under a revoked grant.
Targets' sshd logs also name the grant id in each certificate's key id.

## For agents

```bash
scitex-security secret request deploy-staging --reason "deploy the staging build" --ttl 10m
scitex-security secret login-ssh deploy-staging -- deploy@staging.example.org uptime
scitex-security secret sign-ssh-key deploy-staging ~/.ssh/tmp.pub > ~/.ssh/tmp-cert.pub
```

`login-ssh` makes a throwaway key, gets a certificate and runs ssh; both
files are deleted when ssh exits. The CA key never leaves the keeper.
