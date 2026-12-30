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
    git -C "../.." archive --format=tar 11eceb626da7b638ddf5a7b377ae5acef15bdc6f >"$out/source.tar"
fi
cd "$out"
echo 'c24784e5324f41a59cd2eaa6f14119c0eacc794922a1d13694bb61e39634a66f  source.tar' | sha256sum -c -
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
python3 - "$out/summary" <<'PY'
import csv, pathlib, sys
root = pathlib.Path(sys.argv[1])
with (root/'decisions.csv').open() as f:
    sites = list(csv.DictReader(f))
    site = sites[1192]
for index in (1517,1527):
    if sites[index]['file']!='src/host_custody.rs' or sites[index]['status']!='complete':
        sys.exit('staged custody group regression')
with (root/'coverage.csv').open() as f:
    row, = [r for r in csv.DictReader(f) if r['file']=='src/bin/lunar_node.rs']
missed = set()
for span in row['missed_lines'].split():
    ends = list(map(int,span.split('-')))
    missed.update(range(ends[0],ends[-1]+1))
if (site['file'] != row['file'] or site['status'] != 'complete'
        or int(row['covered']) < 140 or missed.intersection({73,159,161,162,163,282})):
    sys.exit('lunar retry coverage regression')
PY
cut -d, -f1-11 "$here/decisions.csv" >"$out/expected-sites"
cut -d, -f1-11 "$out/summary/decisions.csv" >"$out/new-sites"
cmp "$out/expected-sites" "$out/new-sites"
if ! diff -u "$here/decisions.csv" "$out/summary/decisions.csv" >"$out/decisions.diff"; then
    echo "Review decision coverage changes in $out/decisions.diff" >&2
fi
python3 "$here/condition_delta.py" --require-retained "$here/decisions.csv" "$out/summary/decisions.csv" >"$out/replay_delta.csv"
python3 "$here/isolate.py" "$out"
python3 "$here/boundary.py" "$out"
diff -u "$here/boundary.csv" "$out/boundary/boundary.csv"
python3 "$here/variant.py" "$out"
python3 "$here/plain_dispatch.py" "$out"
diff -u "$here/reduced.csv" "$out/reduced/reduced.csv"
if ! diff -u "$here/isolated.csv" "$out/isolated/isolated.csv" >"$out/isolated.diff"; then
    echo "Review per-procedure path changes in $out/isolated.diff" >&2
fi
echo "Review $out/summary and retain the private logs."
