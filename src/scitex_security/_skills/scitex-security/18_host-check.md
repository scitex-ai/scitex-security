---
description: |
  [TOPIC] Host check (`host` noun)
  [DETAILS] `scitex-security host check [--json]` and `scitex_security.host.check_host()`: does this Ubuntu/Debian machine run its repaired kernel or is it only installed, which security updates wait, is a restart due and since when; exit codes, what is and is not covered.
tags: [scitex-security-host-check]
---

# Host check (`host`)

Is this machine running the repaired kernel, or is it only installed? Reads
only: no root, no network, nothing is changed.

```bash
scitex-security host check          # one line that says it all, then the details
scitex-security host check --json
```

```text
Something to do: runs 6.8.0-901-generic, not the installed 6.8.0-905-generic; restart needed since at least 2026-05-04.

Ubuntu 24.04 LTS
  todo    kernel     running 6.8.0-901-generic, but 6.8.0-905-generic is installed
  todo    restart    restart needed since at least 2026-05-04, asked for by libc6
  ...
```

| Exit | `status` | Meaning |
|---|---|---|
| 0 | `good` | Nothing to do by what is known here |
| 1 | `todo` | Something to do; what could not be determined is named too |
| 2 | `unknown`, `unsupported` | Could not be determined, or neither Ubuntu nor Debian |

| Area | Looks at |
|---|---|
| `kernel` | Running kernel against the newest installed one of the same flavour, and the build of the same name |
| `restart` | `/run/reboot-required` and its packages, else the kernels. "At least": every package rewrites the marker, so an earlier request may be forgotten |
| `modules` | Modules forbidden in `/etc/modprobe.d` (`install X /bin/false`, `blacklist X`) that are loaded, so the block is not in force |
| `updates` | Security updates by the local package lists, also when a newer ordinary update hides them; a newer kernel on offer is named |
| `lists` | Age of those lists (over 3 days: `todo`), and whether their security part still loads |
| `automatic` | Unattended upgrades on, able to run, and last run. Off is only a note |
| `support` | End of the free security updates (`distro-info-data`) |

```python
from scitex_security.host import check_host

report = check_host()
report.exit_code, report.summary
report.kernel.running, report.kernel.newest_installed, report.kernel.restart_needed
report.updates.security_updates     # None: could not be determined
```

A `None` in `report.kernel` or `report.updates` was not determined;
`report.findings` says why. `report.to_dict()` is the `--json` output.

## Limits

- It compares versions; it does not know which vulnerability a version repairs.
  An installed kernel is "newest" here, not "safe": see also the newer kernel on offer.
- Repairs that only Ubuntu Pro (ESM) gives, live patches, snaps, containers and
  programs outside the package system are not looked at.
- Without the marker (Debian without a package that writes it) a restart is
  judged by the kernel alone, not by libraries.
- WSL: the kernel is Windows' matter (`wsl --update`) and is not judged. In a
  container the kernel belongs to the machine around it: exit 2.
