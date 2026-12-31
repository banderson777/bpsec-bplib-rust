# SPDX-License-Identifier: Apache-2.0
# Operate only on a fresh, private copy and instrument first-party sources there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?provide qualification directory}")
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
mkdir "$out/probe"
tar --exclude=target -cf - Cargo.toml Cargo.lock tests src examples bpsec-kem crypto cuda-gcm | tar xf - -C "$out/probe"
cd "$out/probe"
touch .probe-copy
mapfile -t files < <(find src crypto/src bpsec-kem/src examples -type f -name '*.rs' \
    ! -path 'examples/support/secure_epp_tests.rs' ! -path 'examples/support/concurrent_contacts.rs' \
    ! -path 'examples/support/constellation_host.rs' | LC_ALL=C sort)
CARGO_TARGET_DIR="$out/tool" cargo run --manifest-path "$here/complexity/Cargo.toml" --offline --locked -- --probe "${files[@]}" >"$out/sites.csv"
# GPU evidence builds the identical site map in a separate output tree.
if [[ ${2:-} == --prepare-only ]]; then exit 0; fi
# Test workers and their subprocesses share only this run's private staging log.
# Publish a separate inode, so even a late writer cannot change the snapshot.
test ! -e "$out/observations.log"
work=$(mktemp -d "$out/.decision-XXXXXXXX")
export CARGO_TARGET_DIR="$out/probe-target" DECISION_FILE="$work/events"
export RUSTFLAGS="-A unused-parens"
flags=(--offline --locked --features epp,ltp,spp,pq)
cargo test "${flags[@]}" --workspace --all-targets --no-fail-fast >"$out/probe.log" 2>&1
cargo build "${flags[@]}" --example full_endpoint --example stcp_chain >"$out/probe-apps.log" 2>&1
bash "$here/apps.sh" "$CARGO_TARGET_DIR/debug/examples" "$out/probe"
cmp "$out/summary/endpoint.csv" "$out/probe/endpoint.csv"
test -s "$DECISION_FILE"
install -m 0400 "$DECISION_FILE" "$work/snapshot"
ln -T "$work/snapshot" "$out/observations.log"
cmp "$DECISION_FILE" "$out/observations.log"
unset DECISION_FILE
unlink "$work/snapshot"
unlink "$work/events"
rmdir "$work"
cd "$OLDPWD"
python3 "$here/decisions.py" "$out"
