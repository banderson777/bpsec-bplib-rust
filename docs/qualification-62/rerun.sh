#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Recreate the primary and supplemental CPU runs outside a source checkout.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
tools="$here/../npr7150"
out=$(realpath -m "${1:?new private output directory}")
mkdir "$out"
if test -f "$here/source.tar"; then
    cp "$here/source.tar" "$out/"
else
    git -C "$here/../.." archive --format=tar 04aa3f45c6ea9cc75b44bc751dccd7361303f2fe >"$out/source.tar"
fi
cd "$out"
echo 'a6c5a2f5f355111eeec68414e8bffc874586784f2da6d4653da79ee45af84f83  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
bash "$tools/qualify.sh" "$out"
bash "$tools/repeat_cli.sh" "$out"
cmp "$here/sites.csv" "$out/sites.csv"
for table in tests clippy endpoint mcdc mcdc_vectors complexity; do
    diff -u "$here/$table.csv" "$out/summary/$table.csv"
done
python3 "$here/isolated.py" "$out"
python3 "$tools/variant.py" "$out"
python3 "$tools/plain_dispatch.py" "$out"
python3 "$here/../qualification-91/injection.py" "$out"
bash "$here/modes.sh" "$out"
cd "$out"
sha256sum -c summary/decision.sha256
sha256sum -c cli-repeats.sha256
python3 "$tools/condition_delta.py" --require-retained "$here/decisions.csv" "$out/summary/decisions.csv" >current-delta.csv
