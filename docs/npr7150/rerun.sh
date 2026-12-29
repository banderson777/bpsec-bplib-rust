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
    git -C "../.." archive --format=tar bb038fd8e622f50d891e6eb9fc03da674f4c8141 >"$out/source.tar"
fi
cd "$out"
echo '3327bceab4faa1b009f64422d3eb217cc3c1467403123e5ddb67d59901e1f25b  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
bash "$here/qualify.sh" "$out"
for file in tests.csv dependencies.csv clippy.csv complexity.csv mcdc.csv mcdc_vectors.csv; do
    diff -u "$here/$file" "$out/summary/$file"
done
# Scheduling can change which lines run. Report any differences for review.
if ! diff -u "$here/coverage.csv" "$out/summary/coverage.csv" >"$out/coverage.diff"; then
    echo "Review variable coverage in $out/coverage.diff" >&2
fi
echo "Review $out/summary and retain the private logs."
