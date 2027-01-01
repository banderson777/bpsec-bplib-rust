#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run on the Rust build host. The target's matching OpenSSL development files are required.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
flight=$here/../flight-57
repo=$(realpath "$here/../../..")
out=$(realpath -m "${1:?new output directory}")
OPENSSL_DIR=$(realpath "${OPENSSL_DIR:?extracted target SDK}")
export OPENSSL_DIR
mkdir "$out"
cd "$out"
git -C "$repo" archive --format=tar 0f792f7b56a0909688a250193a2d96aadc034a02 >source.tar
echo '0c146a20aa224faf9366b4a80fe9bbd6a38cb815366313dba27b4f7ca3cf3c4f  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
(rustc -Vv; cargo -V; uname -rm; sha256sum Cargo.lock examples/Makefile.cfs
 cd "$OPENSSL_DIR"; sha256sum include/openssl/configuration-x86_64.h lib64/libcrypto.so.3.5.10 lib64/libssl.so.3.5.10) >"$out/build-host.txt"
python3 -B "$flight/compile.py" "$out/modules" "${LANES:-2}"
bash docs/npr7150/probe.sh "$out" --prepare-only
python3 -B "$here/../startup-recovery/controls.py" "$out/sites.csv" "$out/markers"
python3 -B "$flight/bundle.py" "$out/markers" "$out/markers.json.gz" 276
cd "$out/modules/archives"
# Keep membership stable across hosts with different compiler completion order.
cat "$here"/batches/part{1,2,3,4}.list | LC_ALL=C sort >"$out/assigned"
find . -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | LC_ALL=C sort >"$out/built"
cmp "$out/assigned" "$out/built"
for n in 1 2 3 4;do
    while read -r config;do
        printf '%s\n' "$config"/{rust.a,record.json,rust.d}
    done <"$here/batches/part$n.list" | tar -cf - -T - | gzip -1n >"$out/alma91p$n.tgz"
done
