#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from the checkout on AlmaLinux with trusted, privately transferred build products.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
flight=$here/../flight-57
inputs=$(realpath "${1:?directory containing source.tar and four batches}")
out=$(realpath -m "${2:?new directory}")
core=$(realpath "${CORE_CPU1:?path to native core-cpu1}")
flags=$(realpath "${CFE_FLAGS:?path to bpnode.dir/flags.make}")
prior=$(realpath "${3:?earlier build archive directory}")
mkdir "$out"
cd "$inputs"
echo '95947d37b90cf77cea71d58e11b356cf348491367e74d0e0e2627d61e94a9ad4  source.tar' | sha256sum -c -
mkdir "$out/rust"
tar xf source.tar -C "$out/rust"
cd "$out/rust"
(gcc --version|sed -n '1p'; ld --version|sed -n '1p'; rpm -q openssl-devel
 cd /usr; sha256sum include/openssl/configuration-x86_64.h lib64/libcrypto.so.3.5.10 lib64/libssl.so.3.5.10) >"$out/link-host.txt"
diff <(tail -3 "$inputs/build-host.txt") <(tail -3 "$out/link-host.txt")
for first in 1 3; do
    bash "$here/batch_run.sh" "$out" "$inputs/alma91p$first.tgz" "$inputs/alma91p$((first+1)).tgz"
done
python3 -B "$flight/bundle.py" "$out/data" "$out/images.json.gz" 138
python3 -B "$flight/relink.py" "$out" "$flags" "$out/relinked.csv" "$inputs"/alma91p{1,2,3,4}.tgz
python3 -B "$flight/repeat_ltp.py" "$core" "$flags" "$inputs/alma91p4.tgz" "$out"
gzip -nc "$out/retry.json" >"$out/retry.json.gz"
PYTHONPATH="$here:$flight" python3 -B - "$out" <<'PY'
import check_boot,elf_sync,sys
from pathlib import Path
check_boot.check_image=elf_sync.check_image
check_boot.inspect(Path(sys.argv[1]))
PY
mkdir "$out/locked"
ln -s "$out/data" "$out/locked/data"
python3 -B "$here/../startup-recovery/lock.py" "$core" "$flags" "$inputs/alma91p4.tgz" "$out/locked"
gzip -nc "$out/locked/retry.json" >"$out/after-lock.json.gz"
python3 -B - "$out" "$here/../startup-recovery" <<'PY'
import sys
from pathlib import Path
out=Path(sys.argv[1])
sys.path.insert(0,sys.argv[2])
from verify_startup import challenge, native, unpack
challenge(unpack(out/'after-lock.json.gz'),unpack(out/'images.json.gz')[native.ANOMALY]['delivery']['sha256'],50,True,0)
PY

mkdir "$out/before" "$out/after" "$out/public"
# Link the prior shim in the prior source tree, with the same Rust archives.
mkdir "$out/old"
echo '0c146a20aa224faf9366b4a80fe9bbd6a38cb815366313dba27b4f7ca3cf3c4f  source.tar' | (cd "$prior" && sha256sum -c -)
tar xf "$prior/source.tar" -C "$out/old"
(cd "$out/old"; python3 -B "$here/make_delay.py" "$core" "$flags" "$out/before" "$inputs"/alma91p{3,2}.tgz)
python3 -B "$here/make_delay.py" "$core" "$flags" "$out/after" "$inputs"/alma91p{3,2}.tgz
python3 -B "$here/paired_cases.py" "$core" "$out/after" "$out/public/reproductions.json.gz"
python3 -B "$here/delay_pairs.py" "$core" "$out/before" "$out/after" "$out/pairs.json.gz"
python3 -B "$here/sync_faults.py" "$core" "$out/after" "$out/public/faults.json.gz"
bash "$here/control.sh" "$out/host"
python3 -B "$here/publish_native.py" "$out" "$out/public"
python3 -B - "$here" "$out" <<'PY'
from pathlib import Path
import sys
out=Path(sys.argv[2])
sys.path.insert(0,sys.argv[1])
import assess_sync as checks
folder=out/'public'
images=checks.unpack(out/'images.json.gz')
checks.matrix(checks.unpack(folder/'journals.json.gz'),images,folder)
checks.targeted(checks.unpack(folder/'reproductions.json.gz'),images,folder)
checks.faults(checks.unpack(folder/'faults.json.gz'),images,folder)
for r in checks.unpack(folder/'journals.json.gz'):
    checks.durable(r)
    checks.check('worker_log' in r, 'missing stream')
pairs=checks.unpack(folder/'pairs.json.gz')
checks.check(len(pairs)==48,'pair count')
for a,b in zip(pairs[::2],pairs[1::2]):
    checks.check(checks.overlap(a,b)>0,'pair overlap')
for r in pairs:
    checks.syncs(r)
    checks.durable(r)
    warning=checks.observation(r,'ready')
    checks.check(warning==int(r['delay_ms']==450 and r['build']=='before'),'unexpected synchronization')
PY
