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

## Browser approval

Deploy the review view with a dedicated Unix account on the same host
as the Keeper. List that account in `secret_grants.review_users` and
give it access to the Keeper socket. The account must be distinct from
relay and administrator accounts. It can retrieve pending review details
and submit approval proofs.

Set `SCITEX_SECURITY_KEEPER_REVIEW_SOCKET` to the absolute local socket
path in Django and serve the operator app over HTTPS. The approval form
uses Django sessions and CSRF protection. Keep the request email and the
operator's authenticator in service. The Keeper checks both codes,
applies the original grant rules and records the review actor without
storing either code.

Use `GET api/reviews/` to list pending requests in JSON and obtain a CSRF
cookie. Submit an approval with `POST api/reviews/` and the form fields
`grant_id`, `request_code` and `totp`. Send the same active superuser
session and the CSRF token with the POST. The response contains the grant
ID and resulting Keeper state. The browser form and API share the same
Keeper socket and verification.
