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
    git -C "../.." archive --format=tar e9ff774c3ee01f8f6074dc06fd36b5d21d9d71cf >"$out/source.tar"
fi
cd "$out"
echo '5256d9add745b4e91b00406924960d257092aaf765751cab4c73152481f1c36a  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
export CARGO_TARGET_DIR="$out/cargo" CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
( rustc -Vv; cargo -V; cargo clippy --version; uname -rm; cat /etc/almalinux-release
  getenforce; cat /proc/sys/crypto/fips_enabled; openssl version; sha256sum Cargo.lock ) >../toolchain.txt
args=(--offline --locked --workspace --features epp,ltp,spp,pq)
cargo metadata --locked --offline --format-version 1 --features epp,ltp,spp,pq >../meta.json
for i in 1 2; do
    cargo test "${args[@]}" --all-targets --no-fail-fast >"../test$i.log" 2>&1
done
cargo clippy "${args[@]}" --all-targets --message-format=json >../clippy.jsonl 2>../clippy.log
cargo test "${args[@]}" --doc >../doc.log 2>&1
cargo test --locked --offline --no-default-features --lib >../minimal.log 2>&1
python3 "$here/collect.py" "$out" "$out/summary"
diff -u "$here/tests.csv" "$out/summary/tests.csv"
diff -u "$here/dependencies.csv" "$out/summary/dependencies.csv"
diff -u "$here/clippy.csv" "$out/summary/clippy.csv"
echo "Review $out/summary and retain the private logs."
