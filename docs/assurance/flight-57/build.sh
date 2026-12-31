#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run on the Rust build host. The target's matching OpenSSL development files are required.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../../..")
out=$(realpath -m "${1:?new output directory}")
OPENSSL_DIR=$(realpath "${OPENSSL_DIR:?extracted target SDK}")
export OPENSSL_DIR
mkdir "$out"
cd "$out"
git -C "$repo" archive --format=tar c0ff28a5b00ed68881ac862dee86612c4f46ef2a >source.tar
echo 'eafa528345253a54dc1844876706dea7571039ff37140290f71e3f070c9fd40b  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
(rustc -Vv; cargo -V; uname -rm; sha256sum Cargo.lock examples/Makefile.cfs
 cd "$OPENSSL_DIR"; sha256sum include/openssl/configuration-x86_64.h lib64/libcrypto.so.3.5.10 lib64/libssl.so.3.5.10) >"$out/build-host.txt"
python3 -B "$here/compile.py" "$out/modules" "${LANES:-2}"
python3 -B "$here/markers.py" "$out/markers"
python3 -B "$here/bundle.py" "$out/markers" "$out/markers.json.gz" 276
cd "$out/modules/archives"
for profile in dev release compact; do
    for config in "$profile"-*/; do
        printf '%s\n' "$config"{rust.a,record.json,rust.d}
    done | tar -cf - -T - | gzip -1n >"$out/$profile.tgz"
done
