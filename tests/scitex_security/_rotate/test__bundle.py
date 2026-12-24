"""What a host holds, read from the hashes its probe prints (no hosts, no keys)."""

import pytest

from scitex_security._rotate._bundle import (
    ABSENT,
    MIXED,
    NEW,
    NEWER,
    OTHER,
    PREVIOUS,
    TORN,
    UNKNOWN,
    Bundle,
    _state,
)

BASE, MANIFEST, SIG, REST = "a" * 64, "b" * 64, "c" * 64, "d" * 64
BASE_SIG = "e" * 64
BUNDLE = Bundle("new", "x.gpg", "x.gpg", "ref.gpg", BASE, BASE_SIG, MANIFEST, SIG)


def _probe(manifest, sig, *history):
    lines = [f"{manifest}  manifest.json", f"{sig}  manifest.json.sig"]
    lines += [f"{h}  history/g{i}/manifest.json" for i, h in enumerate(history)]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    "output,expected",
    [
        (_probe(MANIFEST, SIG, BASE), NEW),
        (_probe(MANIFEST, REST, BASE), TORN),
        (_probe(BASE, BASE_SIG), PREVIOUS),
        (_probe(BASE, REST), MIXED),
        (_probe(REST, REST, BASE, MANIFEST), NEWER),
        (_probe(BASE, REST, MANIFEST), NEWER),
        (_probe(REST, REST, BASE), OTHER),
        ("SCITEX_NO_TRUST_DIR\n", ABSENT),
        ("", UNKNOWN),
    ],
    ids=[
        "new",
        "torn",
        "previous",
        "mixed",
        "newer",
        "had-it",
        "other",
        "absent",
        "no-answer",
    ],
)
def test_state_of_a_host(output, expected):
    # Arrange
    bundle = BUNDLE
    # Act
    state, _ = _state(bundle, output)
    # Assert
    assert state == expected


def test_a_removal_bundle_has_no_ciphertext_file():
    # Arrange
    bundle = Bundle(
        "remove", "a.gpg,b.gpg", "a.gpg", "ref.gpg", BASE, BASE_SIG, MANIFEST, SIG
    )
    # Act
    files = bundle.files
    # Assert
    assert files == ["manifest.json", "manifest.json.sig", "install_on_host.sh"]
