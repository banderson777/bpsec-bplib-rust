#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Re-run the test corpus with the exact binary used by the qualification runner.
set -euo pipefail
umask 077
run=$(realpath "${1:?qualified run}")
lab=$(realpath "${2:?fixture output}")
work="$lab/actual"
mkdir "$work" "$work/examples"
touch "$work/.probe-copy"
cp "$lab/fixture.rs" "$work/examples/fixture.rs"
cd "$work"
"$run/tool/debug/npr-complexity" --probe examples/fixture.rs >sites.csv
cmp sites.csv "$lab/fixture-sites.csv"
cmp examples/fixture.rs "$lab/examples/fixture.rs"
export DECISION_FILE="$work/events"
rustc --edition=2021 -Awarnings examples/fixture.rs -o measured
./measured >output
gzip -dc "$lab/original.gz" | cmp - output
gzip -dc "$lab/fixture-events.gz" | cmp - events
{
    echo "$(sha256sum "$run/tool/debug/npr-complexity" | cut -d' ' -f1)  primary"
    echo "$(sha256sum "$lab/target/debug/npr-complexity" | cut -d' ' -f1)  challenge"
    sha256sum sites.csv examples/fixture.rs events output
} >"$lab/exact.sha256"
gzip -nc examples/fixture.rs >"$lab/rewritten.gz"
cat "$lab/exact.sha256"
