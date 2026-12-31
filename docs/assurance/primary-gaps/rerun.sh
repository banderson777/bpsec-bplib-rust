#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from a full Git clone with the local C mission and HDTN already built.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../../..")
out=$(realpath -m "${1:?fresh external results directory}")
HDTN_SOURCE_ROOT=$(realpath "${HDTN_SOURCE_ROOT:?built HDTN tree}")
export HDTN_SOURCE_ROOT
c=$(realpath "${C_ROOT:?C mission source directory}")
build=$(realpath "${C_BUILD:?C native build directory}")
git -C "$repo" cat-file -e 6660fa6ae274ddd0d39721c9a63a6214520962a7^{commit}
mkdir "$out"
cd "$out"
git -C "$repo" archive --format=tar 1637ce84d705d8b714b0a13624ef6cb69f4b7ce6 >source.tar
echo '6de821b889b2132ea1b1cef3271b92608f0a29fe7234c759086885978bfa53fa  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
tools=$PWD/docs/npr7150
# Child listeners publish a bare address with the normal libtest scheduler.
unset RUST_TEST_THREADS
bash "$tools/qualify.sh" "$out"
bash "$tools/repeat_cli.sh" "$out"
bash "$here/supplement.sh" "$out"

# A second copy isolates the old database writer from the primary run.
mkdir "$out/mission" "$out/drivers"
cd "$out/mission"
tar xf "$out/source.tar"
git init -q
git -C "$repo" rev-parse --path-format=absolute --git-path objects >.git/objects/info/alternates
export TMPDIR=$out/drivers RUST_REPO=$PWD CARGO_BUILD_JOBS=1
unset CARGO_TARGET_DIR RUST_BPNODE_SMOKE_REJECTION
# Require a successful exit before recording each driver.
run_driver() {
    local name=$1
    shift
    "$@" >"$TMPDIR/$name.log" 2>&1
    echo "$name PASS" >>"$TMPDIR/results"
}
run_driver hdtn unshare --user --map-current-user --ipc python3 examples/check_hdtn_custody.py \
    "$c" "$build" "$HDTN_SOURCE_ROOT"
run_driver upgrade bash examples/check_sqlite_upgrade.sh
run_driver direct unshare --user --map-current-user --ipc python3 examples/check_mixed_epp.py \
    "$c" "$build" --base 32000 --evidence "$TMPDIR/direct"
run_driver constellation python3 examples/constellation/scenario.py "$TMPDIR/network" \
    --tcpcl-only --session-bundles 4
python3 "$tools/mission_drivers.py" "$TMPDIR" >"$out/missions.json"
bash "$out/rust/docs/assurance/custody-expiry/collect.sh" "$out" "$out/missions.json" "$out/run"
python3 -B "$here/verify_gaps.py" --rerun "$out"
