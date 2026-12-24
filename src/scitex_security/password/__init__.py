"""Password generator: rules, a validated request, and the reference code.

    from scitex_security.password import generate
    generate(length=40, count=3)["passwords"]

Passwords come from the standard-library ``secrets`` module and guarantee at
least one character from every enabled class. Nothing is stored or logged.
Command line: ``scitex-security password make`` / ``password show-rules``.
"""

from ._password_api import PasswordRuleError, generate, rules, snippets
from ._reference import (
    LENGTH_DEFAULT,
    LENGTH_MAX,
    LENGTH_MIN,
    class_alphabets,
    entropy_bits,
    generate_password,
)

__all__ = [
    "LENGTH_DEFAULT",
    "LENGTH_MAX",
    "LENGTH_MIN",
    "PasswordRuleError",
    "class_alphabets",
    "entropy_bits",
    "generate",
    "generate_password",
    "rules",
    "snippets",
]
