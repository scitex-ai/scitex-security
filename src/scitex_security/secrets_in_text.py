"""Keys and tokens left in a text: what kind, and on which line, never the value.

For a host that keeps other people's files: a save or a publication can be
stopped, or its author told, before a key becomes public. Like GitHub's push
protection it knows only shapes that belong to one service and are hardly ever
anything else; a plain ``password = ...`` is not one of them. Everything runs
here: no text leaves the machine, and nothing is tried against a service.

* :func:`find_secrets` reads one text;
* :func:`find_secrets_in_files` reads files, skipping binary and very large ones.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

__all__ = ["MAX_FILE_BYTES", "Secret", "find_secrets", "find_secrets_in_files"]

#: Larger files are data, not notes or code.
MAX_FILE_BYTES = 5_000_000


@dataclass(frozen=True)
class Secret:
    """One key found. It has no field for the value, so none can be shown or logged."""

    kind: str
    line: int
    path: str = ""


# (kind, a word every match holds, the shape). The word is looked for first:
# most texts hold none of them, and are done quickly.
_SHAPES = tuple(
    (kind, word, re.compile(shape))
    for kind, word, shape in (
        ("AWS access key", "A", r"(?<![A-Za-z0-9])A(?:KIA|SIA)[A-Z2-7]{16}(?![A-Za-z0-9])"),
        ("Anthropic API key", "sk-ant-", r"\bsk-ant-[a-z0-9]{3,8}-[A-Za-z0-9_-]{60,}"),
        ("Brave Search API key", "BSA", r"(?<![A-Za-z0-9_-])BSA[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])"),
        ("GitHub token", "gh", r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
        ("GitHub token", "github_pat_", r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"),
        ("GitLab token", "glpat-", r"\bglpat-[A-Za-z0-9_-]{20,}"),
        ("Google API key", "AIza", r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
        ("Groq API key", "gsk_", r"\bgsk_[A-Za-z0-9]{48,}"),
        ("Hugging Face token", "hf_", r"\bhf_[A-Za-z0-9]{34}(?![A-Za-z0-9])"),
        ("npm token", "npm_", r"\bnpm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
        ("OpenAI API key", "T3BlbkFJ", r"\bsk-[A-Za-z0-9_-]{16,}T3BlbkFJ[A-Za-z0-9_-]{16,}"),
        ("PyPI token", "pypi-AgE", r"\bpypi-AgE[A-Za-z0-9_-]{50,}"),
        ("SendGrid API key", "SG.", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
        ("Slack token", "xox", r"\bxox[abprs]-[0-9]{8,}-[A-Za-z0-9-]{16,}"),
        ("Stripe live key", "k_live_", r"\b[sr]k_live_[A-Za-z0-9]{24,}"),
        (
            "private key",
            "PRIVATE KEY",
            # with its body: a text that only names the header line holds no key
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----\s*(?:[A-Za-z-]+:[^\n]*\n\s*)*[A-Za-z0-9+/=]{40,}",
        ),
    )
)  # fmt: skip
_PLACEHOLDER = re.compile(r"example|your|dummy|placeholder|redacted", re.IGNORECASE)


def _is_made_up(found: str) -> bool:
    """``AKIA...EXAMPLE``, ``ghp_xxxxxxxx``: written to show the shape."""
    return bool(_PLACEHOLDER.search(found)) or len(set(found[-16:])) < 6


def find_secrets(text: str, path: str = "") -> list[Secret]:
    """The keys in *text*, in its order."""
    found = []
    for kind, word, shape in _SHAPES:
        if word not in text:
            continue
        for match in shape.finditer(text):
            if not _is_made_up(match.group()):
                found.append((match.start(), kind))
    return [Secret(kind, text.count("\n", 0, at) + 1, path) for at, kind in sorted(found)]


def find_secrets_in_files(
    root: str | Path, paths: Iterable[str | Path]
) -> Iterator[Secret]:
    """The keys in the files *paths* below *root*. Links are not followed."""
    root = Path(root)
    for name in paths:
        path = root / name
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:8192]:
            continue
        yield from find_secrets(data.decode("utf-8", errors="replace"), str(name))
