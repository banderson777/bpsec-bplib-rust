#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Link representative Linux cFE modules without installing or starting them.
set -euo pipefail
umask 077
src=$(realpath "${1:?Rust source tree}")
flags=$(realpath "${2:?native bpnode flags.make}")
out=$(realpath -m "${3:?new build directory}")
mkdir "$out"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
cd "$src"
echo 'selection,bytes,sha256,flags_sha256,entry' >"$out/modules.csv"
# Record the entry point from the dynamic symbol table of the actual module.
link_module() {
    local profile=$1 selection=$2
    shift 2
    local name="$profile-$selection" file="$out/$profile-$selection.so"
    make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$flags" BPNODE_PROFILE="$profile" \
        RUST_TARGET_DIR="$out/target" BPNODE_MODULE="$file" "$@" >"$out/$name.log" 2>&1
    nm -D --defined-only "$file" | awk '{print $3}' | grep -x RustBpNode_AppMain
    echo "$name,$(stat -c %s "$file"),$(sha256sum "$file"|cut -c1-64),$(sha256sum "$flags"|cut -c1-64),RustBpNode_AppMain" >>"$out/modules.csv"
}
link_module dev 110001
link_module release 111111 BPNODE_LTP=1 BPNODE_EPP=1 BPNODE_SPP=1
link_module compact 010000 BPNODE_STCP=0 BPNODE_PAUSE=0
cat "$out/modules.csv"
