#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Supplemental WSL acquisition. No events are added to the primary workspace run.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../../..")
out=$(realpath -m "${1:?new WSL output directory}")
mkdir "$out"
cd "$out"
git -C "$repo" archive --format=tar 075aa05f357be4645f50e7ce8f6199427b30ee84 >source.tar
echo '0af779a36eda42c1d92ea59aff9407c8269f5835272359e74a3e1f71937f0e41  source.tar' | sha256sum -c -
mkdir rust platforms
tar xf source.tar -C rust
cd rust
(rustc -Vv; cargo -V; uname -rm; sha256sum Cargo.lock examples/Makefile.cfs) >"$out/platforms/build-host.txt"
python3 -B docs/assurance/flight-mcdc/builds.py "$PWD" "$out/builds"
cp "$out/builds/builds.csv" "$out/platforms/"
bash docs/npr7150/probe.sh "$out" --prepare-only
cmp "$out/sites.csv" "$here/run/sites.csv"
# Supply the expected map to the legacy GPU and Windows drivers in this private tree.
cp "$out/sites.csv" docs/npr7150/decisions.csv
cp "$out/sites.csv" docs/qualification-3/sites.csv
bash docs/npr7150/gpu.sh "$out/device"
bash docs/qualification-78/accelerator.sh "$out/device"
cp "$out/device"/{cuda.gz,cuda.txt,cuda.csv,cuda_host.txt,cuda_decisions.csv,accelerator.gz,accelerator.txt} "$out/platforms/"
python3 -B docs/qualification-3/windows.py "$out" "$out/windows"
cp docs/qualification-3/{run_windows.ps1,windows.lock} "$out/windows/"
