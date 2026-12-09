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
