---
description: "[TOPIC] Keeper audit history [DETAILS] Export recent verified audit events for an operator console."
tags: [scitex-security-grant-history]
---

# Keeper audit history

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

## Optional operator dashboard

Install the package with the `all` extra. Add `scitex_security._django` to
Django `INSTALLED_APPS` and include `scitex_security._django.urls` at an
operator path. Enable Django's authentication and session middleware and
the app-directories template loader. The HTML view and `api/snapshots/latest/`
require an active superuser. Both responses disable caching.

Set `SCITEX_SECURITY_KEEPER_HISTORY_FILE` to a verified projection from
`secret grant-history`. Have the trusted exporter replace the file
atomically and grant the web process read-only access to that file. Keep
the Keeper socket, raw audit log, and private credentials outside the
web process's permissions. Establish an authenticated transfer between
hosts if the exporter and viewer run on separate hosts.
