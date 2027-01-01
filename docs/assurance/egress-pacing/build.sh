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
git -C "$repo" archive --format=tar 29974c00be3ab69b11eaeb61db8ff09bdaaf23fa >source.tar
echo 'd489bb5d995e3b2735c5233c1ec64c0b43ad98e58e20547da290c6a7f109777f  source.tar' | sha256sum -c -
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
for profile in dev release compact; do
    for config in "$profile"-*/; do
        printf '%s\n' "$config"{rust.a,record.json,rust.d}
    done | tar -cf - -T - | gzip -1n >"$out/$profile.tgz"
done
