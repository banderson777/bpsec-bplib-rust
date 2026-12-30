#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the separately instrumented copy without editing the checked-out source.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
lab=$(realpath -m "${1:?new test output directory}")
mkdir "$lab"
mode=${2:-survey}
extra=()
skip=()
if [[ $mode == focus ]]; then
    extra=(--focus)
    skip=(-- --skip uc74_)
else
    test "$mode" = survey
fi
python3 "$here/prepare.py" "$lab/rust" "${extra[@]}"
cd "$lab/rust"
export CARGO_TARGET_DIR="$lab/target" CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=2 RUSTFLAGS='-A unused-parens -A unused-braces'
export UC_LOG="$lab/inputs.csv"
flags=(--offline --locked --features epp,ltp,spp,pq)
cargo test "${flags[@]}" --workspace --all-targets --no-fail-fast "${skip[@]}" >"$lab/test.log" 2>&1
cargo build "${flags[@]}" --example full_endpoint --example stcp_chain >"$lab/build.log" 2>&1
bash "$here/../../npr7150/apps.sh" "$lab/target/debug/examples" "$lab" >"$lab/apps.log" 2>&1
cmp "$lab/endpoint.csv" "$here/../flight-mcdc/run/endpoint.csv"
PYTHONPATH="$here/../../npr7150" python3 - "$here" "$lab" <<'PY'
from pathlib import Path
import sys
from collect import read_tests,check
here,lab=map(Path,sys.argv[1:])
tested=read_tests(lab/'test.log')
check(tested==read_tests(lab.parent/'cpu/test1.log'),'test identities')
print('Matched tests',len(tested))
PY
if [[ $mode == focus ]]; then
    cargo test "${flags[@]}" --lib uc74_ -- --test-threads=1 >"$lab/directed.log" 2>&1
    grep -q '^test result: ok. 3 passed;' "$lab/directed.log"
    for role in source destination; do
        RUST_BPNODE_SOURCE_NODE=10 RUST_BPNODE_DESTINATION_NODE=50 RUST_BPNODE_EPP_ROLE=$role \
            cargo test "${flags[@]}" --example cfs_bpnode_app uc74_endpoint_routing >>"$lab/roles.log" 2>&1
    done
    test "$(grep -c '^test result: ok. 1 passed;' "$lab/roles.log")" = 2
    if "$lab/target/debug/examples/full_endpoint" source >"$lab/args.log" 2>&1; then
        exit 1
    fi
    grep -q 'usage: full_endpoint' "$lab/args.log"
    (cd "$lab" && sha256sum directed.log roles.log args.log >directed.sha256)
fi
cd "$lab"
sha256sum test.log build.log apps.log inputs.csv endpoint.csv chain.csv rust/sources.csv >witness.sha256
gzip -nc inputs.csv >inputs.gz
wc -l inputs.csv
