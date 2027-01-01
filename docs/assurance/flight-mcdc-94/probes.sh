#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run build on the builder and exercise on the target. Use new private directories.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../../..")
out=$(realpath -m "${2:?new output folder}")
mkdir "$out"
rev=d92a1d2c1dd8ff11158a19dec96c900b05ca4a97
git -C "$repo" archive --format=tar "$rev" >"$out/source.tar"
cd "$out"
echo '95947d37b90cf77cea71d58e11b356cf348491367e74d0e0e2627d61e94a9ad4  source.tar' | sha256sum -c -
mkdir rust
tar xf source.tar -C rust
cd rust
case $1 in
  build)
    export CARGO_INCREMENTAL=0
    bash docs/npr7150/probe.sh "$out" --prepare-only
    python3 -B "$here/compile_probes.py" "$PWD" "$out" "${LANES:-2}"
    cd "$out/modules/archives"
    # Emit exactly three regular entries per job for the streaming reader.
    python3 -B - "$out" <<'PY'
import sys,tarfile
from pathlib import Path
entries=sorted(Path('.').glob('*/record.json'))
if len(entries)!=138:
    raise ValueError(len(entries))
for i in range(6):
    with tarfile.open(Path(sys.argv[1])/f'part-{i}.tgz','w:gz',compresslevel=1) as package:
        for p in entries[23*i:23*i+23]:
            for name in ('rust.a','rust.d','record.json'):
                package.add(p.parent/name)
PY
    ;;
  exercise)
    packages=$(realpath "${3:?absolute package directory}")
    core=$(realpath "${CFE_CORE:?native core path}")
    flags=$(realpath "${CFE_FLAGS:?bpnode flags.make path}")
    for k in {0..5}; do
        python3 -B "$here/measure.py" "$core" "$flags" "$out/native" "$packages/part-$k.tgz"
        for trial in traffic final-traffic; do
            python3 -B "$here/traffic.py" "$core" "$flags" "$out/$trial" "$packages/part-$k.tgz"
        done
        python3 -B "$here/traffic.py" "$core" "$flags" "$out/protected" "$packages/part-$k.tgz" --protected
        python3 -B "$here/preflight.py" "$core" "$flags" "$out/preflight" "$packages/part-$k.tgz"
    done
    for stage in native traffic final-traffic protected preflight; do
        python3 -B "$here/combine.py" "$out/$stage" "$out/$stage.json.gz"
    done
    ;;
  *) echo 'Expected build or exercise' >&2; exit 2;;
esac
