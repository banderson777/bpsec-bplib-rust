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
    git -C "../.." archive --format=tar 8ab9623ccfbf101d7cbd10154cd2c105f46ec712 >"$out/source.tar"
fi
cd "$out"
echo '0f59913d164bd02e9a8b0a2aa34a6a08630cabcf0f6aa2bf941a776cca76f1c1  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
bash "$here/qualify.sh" "$out"
for file in tests.csv dependencies.csv clippy.csv complexity.csv mcdc.csv mcdc_vectors.csv endpoint.csv; do
    diff -u "$here/$file" "$out/summary/$file"
done
# Scheduling can change which lines run. Report any differences for review.
if ! diff -u "$here/coverage.csv" "$out/summary/coverage.csv" >"$out/coverage.diff"; then
    echo "Review variable coverage in $out/coverage.diff" >&2
fi
echo "Review $out/summary and retain the private logs."
