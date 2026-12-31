# Keeper single-operation grants v2

Run `scripts/keeper-bound/run.sh` in the reviewed checkout as an unprivileged
Linux user with the existing Python dependencies, pytest, GnuPG, OpenSSL
and writable /dev/shm. One file exercises synthetic approvals, disposable
keyrings, a private Unix socket and loopback HTTPS. Require six passing
cases and no skips. This does not verify SSH isolation or live mail.

## Scope

The single switch `enforce_github_admin` covers both `github-admin*` and
`bound-*`. The default is **off**. Both use legacy grant rules while off,
including repeat reads where allowed, even if a binding is staged.
When enforced, require exactly one
of bound_http or bound_script per allowed stem. No assignment means denial.
Raw reads, arbitrary commands and SSH certificates cannot use a bound grant.
Never store the same credential under an unprotected alias.

## Script variant

Each approval authorizes at most one start of the exact reviewed script.
The script receives the credential in `GH_TOKEN` and its children inherit it
unless the script removes it. Keeper cannot prevent the script from writing
it out. An independent reviewer must read the entire script before approval
and verify that it never prints, records or exports the credential to an
unintended destination.

### Before enabling script execution

- [ ] Verify the relay UID and private socket are isolated from other agents.
- [ ] Disable memory dumps for the relay, script and descendants.
- [ ] Review and pin dependencies, including sourced files and child programs.
- [ ] SAC compares all 64 SHA-256 digits of the reviewed file against the
      deployed script, configured digest and request. The 12 digits in the
      email are only a cross-check.

### Configuration

Use the installation steps below, replacing the HTTP policy and commands in
steps 4 and 5 with the following. Do not enable on a shared relay. Set the
administrator-owned forced command options --client example-g1, --agent
example and --reviewed-script with an absolute path on that trusted Linux
relay. Keep the file and parents outside agent control. The relay and keeper
must share a private local socket and clock. Only the trusted forced command
may run as this relay UID. No shell, arbitrary socket client, writable startup
files, process inspection by agents, core dumps or environment tracing.

Use a release-class entry without HTTP or SSH policy. With requests blocked,
drain old grants first and verify the exact reviewed SHA-256 independently.
Configure the following example with the actual digest and dedicated UID.
Check the enforcement switch before opening the dedicated route. Do not
mix old and new clients. Require the displayed owner, reason, TTL, RUN and
first 12 digest characters to match the reviewed operation.

```yaml
secret_grants:
  enforce_github_admin: true
  bound_script:
    github-admin-example:
      uid: 1001
      client: example-g1
      agent: example
      generation: 1
      reason: "Run the reviewed change"
      sha256: "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
```

```sh
scitex-security secret request github-admin-example --reason "Run the reviewed change" --ttl 5m --script-sha DIGEST
scitex-security secret exec-script github-admin-example --grant-id ID --script-sha DIGEST --reason "Run the reviewed change"
```

The forced relay opens one regular file up to 1 MiB, checks the full hash,
and seals those bytes in memory before claiming the grant. The keeper consumes
it before releasing the credential over the local socket to the trusted relay.
A failed start also spends the grant. Only the exit status goes back on success.
Bash runs with RUN as its sole argument, cwd /, PATH=/usr/bin:/bin, GH_TOKEN,
no profiles and discarded streams. It cannot rely on its original path.
This is not a sandbox. Review all dependencies and environment inheritance.
Reject scripts that log credentials, accept mutable inputs, launch background
jobs or pass the environment to unrelated children. Expiry prevents a new
start and does not terminate a running process. Operations must fit the
transport timeout. Never repeat an ambiguous outcome.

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
  enforce_github_admin: true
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

4. Check that enabling the switch is authorized for both prefixes.
   Before allowing this name, verify its policy has release set to never,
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

Never roll back by merely switching enforcement off. That reopens legacy
access. Block the relay, drain work, close all grants with the new keeper and verify
none remain live. Stop it and retain the new state and audit history under
restricted access. Old readers cannot load records containing binding.
Restore the previous code and configuration with reserved names denied and
dedicated routes disabled. Use an isolated closed-state copy for the old
reader with no binding records or live approvals. Preserve current replay
protection and audit continuity. If any check fails keep the service stopped.
Check ordinary operations with synthetic data before restoring unrelated
routes. Leave strong access disabled pending a new decision. Never delete
records, revive pending questions or restore shared access to a strong key.
