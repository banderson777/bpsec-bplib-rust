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
    git -C "$here/../.." archive --format=tar c7ba25878966dde1da5e317c80638fa237347eea >"$out/source.tar"
fi
cd "$out"
echo '7bb8e7dd0ba03a621cf91e9e2877735abc2820a5957bfda928d610671c4a5889  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
bash "$tools/qualify.sh" "$out"
bash "$tools/repeat_cli.sh" "$out"
cmp "$here/sites.csv" "$out/sites.csv"
for table in tests clippy endpoint mcdc mcdc_vectors complexity; do
    diff -u "$here/$table.csv" "$out/summary/$table.csv"
done
python3 "$here/replay.py" "$out"
python3 "$tools/variant.py" "$out"
python3 "$tools/plain_dispatch.py" "$out"
python3 "$here/injection.py" "$out"
cd "$out"
sha256sum -c summary/decision.sha256
sha256sum -c cli-repeats.sha256
python3 "$tools/condition_delta.py" --require-retained "$here/decisions.csv" "$out/summary/decisions.csv" >current-delta.csv
