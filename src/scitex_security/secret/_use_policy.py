#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File: src/scitex_security/secret/_use_policy.py

"""What a restricted secret may be used for: its *use policy*.

The administrator declares it when storing the secret (``secret encrypt
--restricted --policy FILE``); the keeper checks it, keeps it next to the
ciphertext as ``NAME.gpg.policy.json``, shows it in the operator's approval
question and pins its SHA-256 in every grant, so what the operator approved
cannot be widened afterwards. A secret stored without a policy file has the
behaviour of version 0.6: it can only be released (``read-granted``).

A secret together with its policy is what the design calls a *binding*: one
named, configured way to use one credential.

::

    release: never            # never (use only) | grant (read-granted allowed)
    http:                     # key-injecting proxy (``secret send-http``)
      upstream: https://api.example.com/client/v4
      header: "Authorization: Bearer {secret}"
      allow: ["GET /zones/*", "PATCH /zones/*/dns_records/*"]
      pass_headers: [X-Audit-Log-Reason]     # optional, besides the usual ones

    ssh_cert:                 # SSH CA: the secret is the CA's private key
      principals: [deploy@staging]
      validity: 5m
      extensions: [permit-pty]
      source_addresses: [203.0.113.0/24]     # optional

``release`` defaults to ``never`` when a use (``http`` or ``ssh_cert``) is
declared: a secret the keeper can use on the agent's behalf need not, and by
default must not, reach the agent. One use per secret.

Rules for ``http`` (each closes a way to send the credential elsewhere):

* ``upstream`` is ``https://`` with ONE exact host name (no wildcard, no
  user info, no query); the agent sends only a method and a path below it.
* ``allow`` lists ``METHOD /path`` rules relative to the upstream's path. A
  ``*`` matches one path segment; a final ``**`` matches the rest. Nothing
  else is a pattern.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Tuple

from ._common import SecretError
from ._grant_model import format_ttl, parse_ttl

POLICY_SUFFIX = ".policy.json"
RELEASE_NEVER, RELEASE_GRANT = "never", "grant"
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
DEFAULT_HEADER = "Authorization: Bearer {secret}"
#: Placeholders a header template may use: the value, or ``base64(value)``.
PLACEHOLDERS = ("{secret}", "{secret_base64}")
SSH_EXTENSIONS = (
    "permit-pty",
    "permit-port-forwarding",
    "permit-agent-forwarding",
    "permit-X11-forwarding",
    "permit-user-rc",
)
MAX_CERT_VALIDITY_S = 3600

_HOST_RE = re.compile(
    r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
)
_TOKEN_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}")
_SEGMENT_RE = re.compile(r"[A-Za-z0-9._~!$&'()+,;=:@%-]+")
_BASE_RE = re.compile(r"(/[A-Za-z0-9._~!$&'()+,;=:@%-]+)*/?")
_PRINCIPAL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")


# ------------------------------------------------------------------- http
@dataclass(frozen=True)
class HttpUse:
    host: str
    port: int
    base: str  # path prefix of the upstream, no trailing slash ("" or "/v4")
    header_name: str
    header_template: str  # the value, with a placeholder
    allow: Tuple[Tuple[str, Tuple[str, ...]], ...]  # (method, segments)
    pass_headers: Tuple[str, ...] = ()

    def origin(self) -> str:
        port = "" if self.port == 443 else f":{self.port}"
        return f"https://{self.host}{port}"

    def describe(self) -> str:
        rules = ", ".join(f"{m} {'/' + '/'.join(s)}" for m, s in self.allow)
        return f"HTTPS to {self.origin()}{self.base} only: {rules}"

    def allows(self, method: str, segments: Tuple[str, ...]) -> bool:
        return any(
            m == method and _match(pattern, segments) for m, pattern in self.allow
        )


def _match(pattern: Tuple[str, ...], segments: Tuple[str, ...]) -> bool:
    for i, part in enumerate(pattern):
        if part == "**":  # only ever last (checked when parsed)
            return True
        if i >= len(segments):
            return False
        if part == "*":
            if not segments[i]:
                return False
        elif part != segments[i]:
            return False
    return len(segments) == len(pattern)


def _upstream(text: Any) -> "tuple[str, int, str]":
    raw = str(text or "")
    if not raw.startswith("https://"):
        raise SecretError("http.upstream must start with https:// (no plain HTTP)")
    rest = raw[len("https://") :]
    authority, _, path = rest.partition("/")
    path = "/" + path if path else ""
    if any(c in raw for c in "?#@\\ \t\r\n*"):
        raise SecretError(
            "http.upstream: one exact host, no user info, query, fragment or "
            "wildcard (e.g. https://api.example.com/v4)"
        )
    host, _, port_text = authority.partition(":")
    host = host.lower()
    if not _HOST_RE.fullmatch(host) or host.replace(".", "").isdigit():
        raise SecretError(
            f"http.upstream: '{host}' is not a host name (an IP address or a "
            "pattern is not accepted: the certificate is checked for the name)"
        )
    port = 443
    if port_text:
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            raise SecretError(f"http.upstream: bad port '{port_text}'")
        port = int(port_text)
    if not _BASE_RE.fullmatch(path) or any(s in (".", "..") for s in path.split("/")):
        raise SecretError("http.upstream: bad path")
    return host, port, path.rstrip("/")


def _header(text: Any) -> "tuple[str, str]":
    raw = str(text or DEFAULT_HEADER)
    name, sep, value = raw.partition(":")
    value = value.strip()
    if not sep or not _TOKEN_RE.fullmatch(name.strip()):
        raise SecretError("http.header must look like 'Name: value {secret}'")
    if sum(value.count(p) for p in PLACEHOLDERS) != 1:
        raise SecretError(
            "http.header must contain exactly one {secret} (or {secret_base64})"
        )
    if any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise SecretError("http.header: printable ASCII only")
    return name.strip(), value


def _rule(text: Any) -> "tuple[str, Tuple[str, ...]]":
    method, _, path = str(text).strip().partition(" ")
    path = path.strip()
    if method not in METHODS:
        raise SecretError(
            f"http.allow: '{text}': the method must be one of {' '.join(METHODS)}"
        )
    if not path.startswith("/"):
        raise SecretError(f"http.allow: '{text}': the path must start with /")
    parts = tuple(path[1:].split("/")) if path != "/" else ()
    for i, part in enumerate(parts):
        if part == "**" and i == len(parts) - 1:
            continue
        if part == "*":
            continue
        if not _SEGMENT_RE.fullmatch(part) or part in (".", ".."):
            raise SecretError(
                f"http.allow: '{text}': a segment is a literal, '*' (one "
                "segment) or a final '**' (the rest)"
            )
    return method, parts


def _http(section: Any) -> HttpUse:
    if not isinstance(section, Mapping):
        raise SecretError("http: expected a mapping")
    unknown = set(section) - {"upstream", "header", "allow", "pass_headers"}
    if unknown:
        raise SecretError(f"http: unknown key(s): {', '.join(sorted(unknown))}")
    host, port, base = _upstream(section.get("upstream"))
    name, template = _header(section.get("header"))
    rules = section.get("allow")
    if not rules or isinstance(rules, str):
        raise SecretError("http.allow: list at least one 'METHOD /path' rule")
    passed = tuple(str(h).lower() for h in section.get("pass_headers") or ())
    for h in passed:
        if not _TOKEN_RE.fullmatch(h):
            raise SecretError(f"http.pass_headers: bad header name '{h}'")
    return HttpUse(
        host=host,
        port=port,
        base=base,
        header_name=name,
        header_template=template,
        allow=tuple(_rule(r) for r in rules),
        pass_headers=passed,
    )


# -------------------------------------------------------------------- ssh
@dataclass(frozen=True)
class SshCertUse:
    principals: Tuple[str, ...]
    validity_s: int = 300
    extensions: Tuple[str, ...] = ()
    source_addresses: Tuple[str, ...] = ()

    def describe(self) -> str:
        where = (
            f", from {', '.join(self.source_addresses)}"
            if self.source_addresses
            else ""
        )
        ext = ", ".join(self.extensions) if self.extensions else "no forwarding, no pty"
        return (
            f"SSH certificates for {', '.join(self.principals)} only, each valid "
            f"{format_ttl(self.validity_s)} ({ext}{where})"
        )


def _ssh_cert(section: Any) -> SshCertUse:
    if not isinstance(section, Mapping):
        raise SecretError("ssh_cert: expected a mapping")
    unknown = set(section) - {
        "principals",
        "validity",
        "extensions",
        "source_addresses",
    }
    if unknown:
        raise SecretError(f"ssh_cert: unknown key(s): {', '.join(sorted(unknown))}")
    principals = section.get("principals")
    if not principals or isinstance(principals, str):
        raise SecretError("ssh_cert.principals: list at least one principal")
    for p in principals:
        if not _PRINCIPAL_RE.fullmatch(str(p)):
            raise SecretError(f"ssh_cert.principals: bad principal '{p}'")
    validity = parse_ttl(section.get("validity", "5m"))
    if validity > MAX_CERT_VALIDITY_S:
        raise SecretError(
            f"ssh_cert.validity: at most {format_ttl(MAX_CERT_VALIDITY_S)}"
        )
    extensions = tuple(str(e) for e in section.get("extensions") or ())
    for e in extensions:
        if e not in SSH_EXTENSIONS:
            raise SecretError(
                f"ssh_cert.extensions: '{e}' is not one of {' '.join(SSH_EXTENSIONS)}"
            )
    sources = []
    for s in section.get("source_addresses") or ():
        try:
            sources.append(str(ipaddress.ip_network(str(s), strict=False)))
        except ValueError:
            raise SecretError(f"ssh_cert.source_addresses: bad address '{s}'") from None
    return SshCertUse(
        principals=tuple(str(p) for p in principals),
        validity_s=validity,
        extensions=extensions,
        source_addresses=tuple(sources),
    )


# ----------------------------------------------------------------- policy
@dataclass(frozen=True)
class UsePolicy:
    release: str = RELEASE_GRANT
    http: Optional[HttpUse] = None
    ssh_cert: Optional[SshCertUse] = None
    raw: dict = field(default_factory=dict, compare=False)

    @property
    def releasable(self) -> bool:
        return self.release == RELEASE_GRANT

    def describe(self) -> str:
        """One line for the operator's question and for ``grant-status``."""
        uses = [u.describe() for u in (self.http, self.ssh_cert) if u is not None]
        if not uses:
            return ""
        tail = (
            "the agent never receives the value"
            if not self.releasable
            else "the value may also be released (read-granted)"
        )
        return f"{'; '.join(uses)}; {tail}"


def parse_policy(data: Optional[Mapping[str, Any]]) -> UsePolicy:
    """Check a policy mapping; raise :class:`SecretError` on anything odd."""
    if not data:
        return UsePolicy()
    if not isinstance(data, Mapping):
        raise SecretError("the use policy must be a mapping")
    unknown = set(data) - {"release", "http", "ssh_cert"}
    if unknown:
        raise SecretError(f"use policy: unknown key(s): {', '.join(sorted(unknown))}")
    if "http" in data and "ssh_cert" in data:
        raise SecretError("use policy: one use per secret (http or ssh_cert)")
    http = _http(data["http"]) if "http" in data else None
    ssh = _ssh_cert(data["ssh_cert"]) if "ssh_cert" in data else None
    default = RELEASE_NEVER if (http or ssh) else RELEASE_GRANT
    release = str(data.get("release", default))
    if release not in (RELEASE_NEVER, RELEASE_GRANT):
        raise SecretError("use policy: release is 'never' or 'grant'")
    if release == RELEASE_NEVER and not (http or ssh):
        raise SecretError(
            "use policy: release: never needs a use (http or ssh_cert), "
            "or the secret could not be used at all"
        )
    return UsePolicy(release=release, http=http, ssh_cert=ssh, raw=dict(data))


def encode_policy(policy: UsePolicy) -> bytes:
    """The canonical file content (what the grant's digest is taken of)."""
    raw = dict(policy.raw)
    raw["release"] = policy.release
    return (json.dumps(raw, sort_keys=True, ensure_ascii=True) + "\n").encode()


def policy_path(store: Path, name: str) -> Path:
    return store / (name + POLICY_SUFFIX)


def load_policy(store: Path, name: str) -> "tuple[UsePolicy, str]":
    """(policy, sha256 of the file) for the stored secret ``name``
    (``X.gpg``); no file is the 0.6 behaviour (release only) and digest ''."""
    path = policy_path(store, name)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return UsePolicy(), ""
    try:
        policy = parse_policy(json.loads(raw))
    except (ValueError, SecretError) as exc:
        reason = exc.message if isinstance(exc, SecretError) else "not JSON"
        raise SecretError(f"the stored use policy of '{name}' is invalid: {reason}")
    return policy, hashlib.sha256(raw).hexdigest()


__all__ = [
    "HttpUse",
    "SshCertUse",
    "UsePolicy",
    "encode_policy",
    "load_policy",
    "parse_policy",
    "policy_path",
]

# EOF
