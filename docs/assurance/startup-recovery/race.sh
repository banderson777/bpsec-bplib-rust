#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compare the original WAL switch (with diagnostics) and the pinned repair on fresh files.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
repo=$(realpath "$here/../../..")
work=$(realpath -m "${1:?new external directory}")
mkdir "$work"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
for stage in before after; do
    rev=e9a0a4e9c22a325f52ba9edd480f685639902fc1
    if [[ $stage == before ]]; then rev=3b282ef0e08ce6e7d87dc27442f3bc01ca38f25f; fi
    mkdir "$work/$stage"
    cd "$work/$stage"
    git -C "$repo" archive --format=tar "$rev" | tar xf -
    if [[ $stage == before ]]; then
        git apply "$here/diagnostic.patch"
    fi
    cargo test --no-run --locked --offline --features epp,ltp,spp,pq --lib --message-format=json >build.jsonl
    exe=$(python3 - <<'PY'
import json
with open('build.jsonl') as stream:
    binary, = [o['executable'] for o in map(json.loads,stream)
               if o.get('executable') and o['profile']['test'] and o['target']['name']=='bpsec_bplib_rust']
print(binary)
PY
)
    for trial in {1..60}; do
        "$exe" concurrent_protected_admissions_are_atomic >"$trial.log" 2>&1 ||
            { test "$stage" == before && grep -q 'switching to WAL: SqliteFailure(Error { code: DatabaseBusy' "$trial.log"; }
    done
    cat {1..60}.log | gzip -nc >"$work/$stage-open.gz"
    echo "$stage $(grep -l '^test result: ok. 1 passed' *.log|wc -l) successful opens out of 60"
done
