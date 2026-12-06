---
description: |
  [TOPIC] Password generator (`password` noun)
  [DETAILS] `scitex-security password generate|rules` and `scitex_security.password`: random passwords from `secrets`, character classes, length and count limits, entropy, standalone reference code.
tags: [scitex-security-password-generator]
---

# Password generator (`password`)

Random passwords from the standard-library `secrets` module. Every enabled
class appears at least once; a candidate that misses a class is redrawn whole,
so every valid password is equally likely. Nothing is stored or logged.

```bash
scitex-security password generate                         # 32 characters, all four classes
scitex-security password generate --length 40 --count 3   # 3 passwords of 40 characters
scitex-security password generate --classes lower,digits --avoid-look-alike
scitex-security password generate --symbols '-_' --json   # full result incl. entropy_bits
scitex-security password rules [--json]                   # classes, defaults, limits
```

stdout is the passwords only (one per line); the entropy goes to stderr. A
request outside the rules exits 2.

```python
from scitex_security.password import generate, rules, PasswordRuleError

result = generate(length=40, count=3, classes=["lower", "digits"])
result["passwords"], result["entropy_bits"]
rules()["length"]            # {"default": 32, "min": 8, "max": 128}
```

Limits: length 8 to 128, count 1 to 10. Symbols default to `!@.?_`; any subset of
`!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~` may be given. `snippets()` returns the
standalone Python and JavaScript reference code as text, for a program that
wants to generate on its own machine.
