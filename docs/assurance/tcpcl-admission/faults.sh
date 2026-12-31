#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Link the stand-alone controls to the default workspace test build before cache cleanup.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?qualification output}")
target=$out/cargo/debug
mkdir "$out/admission"
cd "$out/admission"
# Select the full-feature library used by the example, excluding the minimal build.
mapfile -t libs < <(find "$target" -name 'libbpsec_bplib_rust-*.rlib')
mapfile -t sqlite < <(find "$target" -name 'librusqlite-*.rlib')
paths=()
while read -r folder; do paths+=(-L "dependency=$folder"); done < <(
    find "$target" -name '*.rlib' -o -name '*.so' | sed 's|/[^/]*$||' | sort -u)
for library in "${libs[@]}"; do
    for db in "${sqlite[@]}"; do
        if rustc --test --edition=2021 -Dwarnings "${paths[@]}" --extern "bpsec_bplib_rust=$library" \
             --extern "rusqlite=$db" "$here/admission_faults.rs" -o controls 2>>link.log; then
            sha256sum "$library" "$db" controls | sed 's|  .*/|  |' >linked.sha256
            ./controls --test-threads=1 >transcript.log 2>&1
            cat transcript.log
            exit 0
        fi
    done
done
cat link.log >&2
exit 1
