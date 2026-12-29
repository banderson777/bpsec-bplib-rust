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
    git -C "../.." archive --format=tar 202324b1df850c4f39c24ba95688a6c6d66d989d >"$out/source.tar"
fi
cd "$out"
echo '5908d821db893cb97e32891d137ee2b1844f0ab5ec8b924b0e8b52988df81844  source.tar' | sha256sum -c -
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
