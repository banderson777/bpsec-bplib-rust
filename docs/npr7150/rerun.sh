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
    git -C "../.." archive --format=tar 7d9a853473d681750d5faadb3700814aa0350fe2 >"$out/source.tar"
fi
cd "$out"
echo 'a9b233addd365dae5bdd88ed88ab0249a459c8252e589877006ea54358076c39  source.tar' | sha256sum -c -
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
# Require the same syntax and source identity even if paths vary with timing.
cut -d, -f1-11 "$here/decisions.csv" >"$out/expected-sites"
cut -d, -f1-11 "$out/summary/decisions.csv" >"$out/new-sites"
cmp "$out/expected-sites" "$out/new-sites"
if ! diff -u "$here/decisions.csv" "$out/summary/decisions.csv" >"$out/decisions.diff"; then
    echo "Review decision coverage changes in $out/decisions.diff" >&2
fi
echo "Review $out/summary and retain the private logs."
