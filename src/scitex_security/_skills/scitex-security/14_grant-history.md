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

The operator approves on the page: one tap plus the 6 digits of his keeper
authenticator entry, or refuses with one tap. No code from a mail.

Give the console a dedicated account on the Keeper host, listed in
`secret_grants.review_users` and distinct from relay and administrator
accounts. It can list pending requests, refuse one, and pass on an
approval; the approval still needs the operator's authenticator code
(window `review_totp_max_age`, default 60 s), so the account alone
approves nothing.

Reach the Keeper either way (not both):

- same host: `SCITEX_SECURITY_KEEPER_REVIEW_SOCKET` = absolute socket path;
- another host (scitex.ai): `SCITEX_SECURITY_KEEPER_REVIEW_RELAY` = an argv
  such as `["ssh", "-T", "scitex-keeper-review"]`, whose key on the Keeper
  forces `scitex-security secret relay-review --socket S`.

A notifier needs less: give it its own key that forces `relay-review
--pending-only --socket S`. It gets the ids of pending requests, no names or
reasons, and can neither approve nor refuse.

With `channel_options.approve_url` set, the mail is a notice with that link
and no code; the mailbox is not read for answers (`mail_replies: false`
unless set). `serve-grants` refuses notice mode without `review_users`.

`GET api/reviews/` lists pending requests in JSON and sets the CSRF cookie.
`POST api/reviews/` with `grant_id` and `totp` approves; with `grant_id`
and `decision=refuse` refuses. Send the active superuser session and the
CSRF token. The answer has the grant ID, the Keeper state and, when not
approved, the reason. Audit: `console-review` / `console-deny` with the
operator label and `via: console`; codes are never recorded.
