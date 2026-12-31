# Keeper single-operation grants v1

Run `scripts/keeper-bound/run.sh` in the reviewed checkout as an unprivileged
Linux user with the existing Python dependencies, pytest, GnuPG, OpenSSL
and writable /dev/shm. One file exercises synthetic approvals, disposable
keyrings, a private Unix socket and loopback HTTPS. Require three passing
groups and no skips. This does not verify SSH isolation or live mail.

## Scope

Reserved stems are `github-admin`, `github-admin-*` and `bound-*`.
Missing assignments deny access. Old raw reads, arbitrary commands, unbound
HTTP and SSH certificates are unavailable for these names. Other names
retain their existing behavior. Never keep the same credential under an
alias. Each reserved name supports one fixed HTTP operation without caller
headers, query or body. General Git operations and requests requiring a
JSON body remain unsupported. Do not deploy for those workflows.

## Install after independent review and authorization

1. Record installed code versions, configuration and the approved commit.
   Verify a clean checkout and the test result above. Block new requests
   at the relay, drain in-flight work, close all live grants and verify none
   remain. Stop the old keeper. Preserve protected copies of the configuration,
   policies, closed state and audit log. Keep factor replay state current.
2. Require an exclusive relay identity per assignment. The administrator
   fixes both `--client example-g1` and `--agent example` in the forced
   `secret relay-grants` command. Restrict the trusted relay UID to that
   transport with no shell, forwarding or arbitrary socket access. Stop if
   another agent can use this identity. The client suffix must be -g followed
   by the generation. On reassignment retire the old route first, change the
   client and increase the generation even for a returning agent. Preserve
   grant history. Never mix keeper versions or configurations on one state.
3. Stage the same reviewed commit on the keeper, relay and clients through
   the existing package deployment process. Use a trusted configuration and
   working directory. Merge this example into the existing secret_grants
   section, preserving factors and allow/deny filters. Use the relay UID on
   the keeper, a bare registered name and a short, non-sensitive reason that
   survives mail formatting unchanged.

```yaml
secret_grants:
  bound_http:
    bound-example:
      uid: 1001
      client: example-g1
      agent: example
      generation: 1
      reason: "Check the example zone"
      method: GET
      path: /zones/z1
```

4. Before allowing this name, verify its policy has release set to never,
   an approved HTTPS origin and base, only the intended method and path,
   status-only responses and no SSH section. Start the updated keeper with
   the relay still closed. Verify policy loading, audit continuity and zero
   live grants. Use a disposable staging identity to check the approval shows
   the ID, owner, purpose, TTL and exact operation. Enable only the verified
   dedicated route.
5. Request with `secret request bound-example --reason "Check the example zone" --ttl 5m`.
   After approval use `secret exec-http bound-example GET /zones/z1 --grant-id ID --reason "Check the example zone"`.
   Replace ID with the approved request ID. Cancel before use with
   `secret revoke ID`. The keeper consumes the grant before dispatch. A failed
   response still spends it. Check the remote outcome before requesting again.

## Rollback

Block the relay, drain work, close all grants with the new keeper and verify
none remain live. Stop it and retain the new state and audit history under
restricted access. Old readers cannot load records containing binding.
Restore the previous code and configuration with reserved names denied and
dedicated routes disabled. Use an isolated closed-state copy for the old
reader with no binding records or live approvals. Preserve current replay
protection and audit continuity. If any check fails keep the service stopped.
Check ordinary operations with synthetic data before restoring unrelated
routes. Leave strong access disabled pending a new decision. Never delete
records, revive pending questions or restore shared access to a strong key.
