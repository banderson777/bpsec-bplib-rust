#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the checkout on AlmaLinux with trusted, privately transferred build products.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
inputs=$(realpath "${1:?directory containing source.tar and three profile packages}")
out=$(realpath -m "${2:?new directory}")
core=$(realpath "${CORE_CPU1:?path to native core-cpu1}")
flags=$(realpath "${CFE_FLAGS:?path to bpnode.dir/flags.make}")
mkdir "$out"
cd "$inputs"
echo 'eafa528345253a54dc1844876706dea7571039ff37140290f71e3f070c9fd40b  source.tar' | sha256sum -c -
mkdir "$out/rust"
tar xf source.tar -C "$out/rust"
cd "$out/rust"
(gcc --version|sed -n '1p'; ld --version|sed -n '1p'; rpm -q openssl-devel
 cd /usr; sha256sum include/openssl/configuration-x86_64.h lib64/libcrypto.so.3.5.10 lib64/libssl.so.3.5.10) >"$out/link-host.txt"
diff <(tail -3 "$inputs/build-host.txt") <(tail -3 "$out/link-host.txt")
for profile in dev release compact; do
    python3 -B "$here/link.py" "$core" "$flags" "$out/data" "$inputs/$profile.tgz"
done
python3 -B "$here/bundle.py" "$out/data" "$out/images.json.gz" 138
python3 -B "$here/relink.py" "$out" "$flags" "$out/relinked.csv" "$inputs"/{dev,release,compact}.tgz
python3 -B "$here/repeat_ltp.py" "$core" "$flags" "$inputs/compact.tgz" "$out"
gzip -nc "$out/retry.json" >"$out/retry.json.gz"
python3 -B "$here/check_boot.py" "$out"
