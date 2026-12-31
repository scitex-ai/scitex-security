#!/usr/bin/env bash
# Run only the isolated Keeper integration file, without user configuration.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd -P)
python=$(command -v python3)
[[ "$python" = /* ]]
for tool in gpg gpgconf openssl; do
    PATH=/usr/bin:/bin command -v "$tool" >/dev/null
done
scratch=$(mktemp -d /dev/shm/keeper.XXXXXXXX)
cd "$scratch"
env -i PATH=/usr/bin:/bin HOME="$scratch" TMPDIR="$scratch" LC_ALL=C.UTF-8 \
    PYTHONPATH="$root/src" PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
    "$python" -B -m pytest -c /dev/null -p no:cacheprovider --noconftest \
    --basetemp="$scratch/t" -q --tb=short --show-capture=no \
    "$root/tests/scitex_security/secret/test__grant_binding.py"
