"""Keys left in a text are found by their shape, and their values never shown."""

import pytest

from scitex_security.secrets_in_text import find_secrets, find_secrets_in_files

# Put together here, so that this file itself holds nothing that looks like a key.
BODY = "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
KEYS = {
    "AWS access key": "AK" + "IA" + "QZ7RT2WY4KLM5NPV",
    "Anthropic API key": "sk-" + "ant-" + "api03-" + BODY,
    "Brave Search API key": "BS" + "A" + BODY[:28],
    "GitHub token": "gh" + "p_" + BODY[:36],
    "GitLab token": "gl" + "pat-" + BODY[:20],
    "Google API key": "AI" + "za" + BODY[:35],
    "Groq API key": "gs" + "k_" + BODY[:52],
    "Hugging Face token": "h" + "f_" + BODY[:34],
    "npm token": "np" + "m_" + BODY[:36],
    "OpenAI API key": "sk-" + BODY[:20] + "T3Blbk" + "FJ" + BODY[:20],
    "PyPI token": "pypi" + "-AgE" + BODY[:60],
    "SendGrid API key": "S" + "G." + BODY[:22] + "." + BODY[:43],
    "Slack token": "xo" + "xb-" + "1234567890-" + BODY[:24],
    "Stripe live key": "sk" + "_live_" + BODY[:24],
    "private key": "-----BEGIN RSA PRIVATE" + " KEY-----\n" + BODY,
}


@pytest.mark.parametrize("kind", KEYS)
def test_a_key_is_found_by_its_kind(kind):
    # Arrange
    text = f"import os\n\nkey = '{KEYS[kind]}'\n"
    # Act
    found = [(s.kind, s.line) for s in find_secrets(text)]
    # Assert
    assert found == [(kind, 3)]


def test_what_was_found_does_not_hold_the_value():
    # Arrange
    text = " ".join(KEYS.values())
    # Act
    shown = repr(find_secrets(text))
    # Assert
    assert BODY[:16] not in shown


@pytest.mark.parametrize(
    "text",
    [
        "password = hunter2 and token: abc123",
        "AK" + "IA" + "IOSFODNN7EXAMPLE",
        "gh" + "p_" + "x" * 36,
        "The file starts with -----BEGIN PRIVATE" + " KEY----- and a body.",
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "doi:10.1038/s41586-020-2649-2, task-force, ask-ant-hill",
        "",
    ],
)
def test_other_text_is_left_alone(text):
    # Arrange
    # Act
    found = find_secrets(text)
    # Assert
    assert found == []


def test_files_are_named_with_their_line(tmp_path):
    # Arrange
    (tmp_path / "a.py").write_text("x = 1\nk = '" + KEYS["GitHub token"] + "'\n")
    (tmp_path / "b.txt").write_text("nothing here")
    # Act
    found = list(find_secrets_in_files(tmp_path, ["a.py", "b.txt", "missing.txt"]))
    # Assert
    assert [(s.path, s.line, s.kind) for s in found] == [("a.py", 2, "GitHub token")]


def test_binary_files_and_links_are_skipped(tmp_path):
    # Arrange
    key = KEYS["GitHub token"]
    (tmp_path / "data.bin").write_bytes(b"\x00\x01" + key.encode())
    (tmp_path / "outside.txt").write_text(key)
    (tmp_path / "link.txt").symlink_to(tmp_path / "outside.txt")
    # Act
    found = list(find_secrets_in_files(tmp_path, ["data.bin", "link.txt"]))
    # Assert
    assert found == []


def test_a_large_text_is_read_in_a_moment():
    # Arrange
    import time

    text = ("A line of ordinary prose with GitHub, AWS and a price of 1,200.\n" * 60_000)
    start = time.perf_counter()
    # Act
    find_secrets(text)
    # Assert
    assert time.perf_counter() - start < 5
