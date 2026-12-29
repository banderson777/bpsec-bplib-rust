#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the pinned archive in a fresh directory. Keep full logs private.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?Provide a new results directory}"
out=$(realpath "$1")
cd "$here"
python3 verify.py
if test -f source.tar; then
    cp source.tar "$out/"
else
    git -C "../.." archive --format=tar 7167254ff002e9fffe595b1465cad09b06b52f65 >"$out/source.tar"
fi
cd "$out"
echo 'f7c357d2f7f1e941deaef4b1e8b8ffd54f05d5c1bdfe163f33cc45680f097257  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
bash "$here/qualify.sh" "$out"
bash "$here/repeat_cli.sh" "$out"
for file in tests.csv dependencies.csv clippy.csv complexity.csv mcdc.csv mcdc_vectors.csv endpoint.csv; do
    diff -u "$here/$file" "$out/summary/$file"
done
# Scheduling can change which lines run. Report any differences for review.
if ! diff -u "$here/coverage.csv" "$out/summary/coverage.csv" >"$out/coverage.diff"; then
    echo "Review variable coverage in $out/coverage.diff" >&2
fi
# Require the same syntax and source identity even if paths vary with timing.
cut -d, -f1-11 "$here/decisions.csv" >"$out/expected-sites"
cut -d, -f1-11 "$out/summary/decisions.csv" >"$out/new-sites"
cmp "$out/expected-sites" "$out/new-sites"
if ! diff -u "$here/decisions.csv" "$out/summary/decisions.csv" >"$out/decisions.diff"; then
    echo "Review decision coverage changes in $out/decisions.diff" >&2
fi
python3 "$here/condition_delta.py" "$here/decisions.csv" "$out/summary/decisions.csv" >"$out/replay_delta.csv"
python3 "$here/isolate.py" "$out"
if ! diff -u "$here/isolated.csv" "$out/isolated/isolated.csv" >"$out/isolated.diff"; then
    echo "Review per-procedure path changes in $out/isolated.diff" >&2
fi
echo "Review $out/summary and retain the private logs."
