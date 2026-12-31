"""Keeper-only, single-operation grants for reserved credential names.

The forced relay command must own an exclusive client name per assignment.
Never infer ownership from an agent label or a generation sent in a request.
"""

import re

from ._common import SecretError
from ._grant_mail_text import shown_reason
from ._grant_model import APPROVED, PENDING, REVOKED, clean_reason, secret_name
from ._use_http_check import check_request


def reserved(name):
    stem = name.removesuffix(".gpg")
    return stem == "github-admin" or stem.startswith(("github-admin-", "bound-"))


def _positive(n):
    return type(n) is int and n > 0


def _config(settings, name):
    entries = settings.bound_http
    if type(entries) is not dict:
        return None
    rule = entries.get(name[:-4])
    if type(rule) is not dict or set(rule) != {
        "uid",
        "client",
        "agent",
        "generation",
        "reason",
        "method",
        "path",
    }:
        return None
    if not _positive(rule["uid"]) or not _positive(rule["generation"]):
        return None
    if not all(
        type(v) is str for k, v in rule.items() if k not in ("uid", "generation")
    ):
        return None
    if not (
        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", rule["client"])
        and rule["client"].endswith(f"-g{rule['generation']}")
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", rule["agent"])
        and rule["method"] in ("GET", "POST", "PUT", "PATCH", "DELETE")
        and re.fullmatch(r"(/[a-zA-Z0-9_-]+)+", rule["path"])
        and shown_reason(rule["reason"]) == rule["reason"]
    ):
        return None
    return dict(rule)


def validate(settings):
    """Reject misspelled policy names instead of falling back to generic grants."""
    entries = settings.bound_http
    if type(entries) is not dict:
        raise SecretError("bound_http must be a mapping")
    for stem in entries:
        if type(stem) is not str or stem.endswith(".gpg") or not reserved(stem):
            raise SecretError("bound_http requires a reserved bare name")
        rule = _config(settings, secret_name(stem))
        if not rule or clean_reason(rule["reason"]) != rule["reason"]:
            raise SecretError("invalid bound HTTP assignment")


def _matches(rule, caller):
    return rule and all(
        rule[k] == getattr(caller, k) for k in ("uid", "client", "agent")
    )


def bind(engine, name, caller, reason, policy):
    """Pin the managed operation before creating or sending a question."""
    if not reserved(name):
        return None
    rule = _config(engine.settings, name)
    if (
        not caller.fixed_agent
        or not _matches(rule, caller)
        or reason != rule["reason"]
        or policy.releasable
        or policy.http is None
        or policy.ssh_cert is not None
    ):
        raise SecretError("dedicated relay and fixed use-only HTTP policy required")
    check_request(policy.http, rule, 0)
    return rule


def describe(rule, policy, grant_id):
    if not rule:
        return policy.describe()
    http = policy.http
    return (
        f"{grant_id} / {rule['client']} / {rule['agent']} / "
        f"{rule['method']} {http.origin()}{http.base}{rule['path']} "
        "(once, no query, caller headers or body, no key release)"
    )


def invalidate(engine, grants, now):
    """Under the state lock, retire stale questions before processing replies."""
    # An older configuration must not cancel the newer assignment.
    for previous in grants:
        if previous.binding:
            rule = _config(engine.settings, previous.name)
            if (
                rule
                and previous.binding != rule
                and previous.binding["generation"] >= rule["generation"]
            ):
                raise SecretError("assignment generation must advance")
    for grant in grants:
        if grant.state not in (PENDING, APPROVED):
            continue
        if not (reserved(grant.name) or grant.binding):
            continue
        rule = _config(engine.settings, grant.name)
        if (
            not _matches(rule, grant)
            or rule != grant.binding
            or rule["reason"] != grant.reason
            or not engine.settings.requestable(grant.name)
            or (
                grant.state == APPROVED
                and (
                    grant.approved_at is None
                    or grant.expires_at != grant.approved_at + grant.ttl_s
                )
            )
            or grant.uses
            or not grant.ciphertext_sha256
            or not grant.policy_sha256
        ):
            engine._close(grant, REVOKED, "assignment no longer valid", now)


def visible(grant, caller):
    if reserved(grant.name) or grant.binding:
        return caller.fixed_agent and grant.belongs_to(caller)
    return grant.same_principal(caller)


def select(grants, caller, selector, everything, own_only):
    if not everything:
        if not selector:
            raise SecretError("name a grant id or a secret, or use --all", code=2)
        wanted = selector if selector.startswith("g-") else secret_name(selector)
        grants = [g for g in grants if wanted in (g.id, g.name)]
    if not own_only:
        return grants
    return [
        g
        for g in grants
        if visible(g, caller)
        and (
            not (reserved(g.name) or g.binding) or (not everything and selector == g.id)
        )
    ]


def authorize(grant, op, request, now):
    """Compare the request to the approval. Forward only the managed fields."""
    if not reserved(grant.name):
        if op == "http.bound" or grant.binding:
            raise SecretError("not a bound grant")
        return request
    rule = grant.binding
    if (
        not rule
        or op != "http.bound"
        or request.get("grant_id") != grant.id
        or any(request.get(k) != rule[k] for k in ("method", "path", "reason"))
        or any(request.get(k) for k in ("body_b64", "headers", "query"))
        or grant.uses
        or grant.expires_at is None
        or not now < grant.expires_at
    ):
        raise SecretError("operation does not match the active approval")
    return {"method": rule["method"], "path": rule["path"]}
