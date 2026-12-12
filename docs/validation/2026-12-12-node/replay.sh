#!/usr/bin/env bash
# Compare the same locked release executable with and without the node changes.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
rep=docs/validation/2026-12-12-node
work=$(mktemp -d "$HOME/node-admission.XXXXXXXX")
echo "Private scratch directory $work" >&2
for mode in before after; do
    dir="$work/$mode"
    mkdir -p "$dir/tests"
    cp -r Cargo.toml Cargo.lock src examples tests "$dir/"
    cp "$rep/admission.rs" "$dir/tests/admission.rs"
    if [[ $mode == before ]]; then
        patch --batch -s -F0 -d "$dir" -p1 < "$rep/before.patch"
    fi
    cargo test --release --locked --offline --manifest-path "$dir/Cargo.toml" \
        --target-dir "$PWD/target" --test admission --no-run --message-format=json > "$dir/build.json"
    python3 - "$dir" <<'PY'
import json, pathlib, shutil, sys
directory = pathlib.Path(sys.argv[1])
entries = map(json.loads, (directory / "build.json").read_text().splitlines())
exe, = [r["executable"] for r in entries if r.get("executable") and r["target"]["name"] == "admission"]
shutil.copy2(exe, directory / "bench")
PY
done
echo 'build,frame_bytes,subjects,elapsed_us,p95_us,write_bytes'
for FRAME_BYTES in 8320 65536; do
    export FRAME_BYTES
    for mode in before after after before; do
        ADMISSION_ROOT=$(mktemp -d "$work/trial.XXXXXXXX")
        export ADMISSION_ROOT
        timeout 90 "$work/$mode/bench" --nocapture > "$ADMISSION_ROOT/log" 2>&1 || { tail "$ADMISSION_ROOT/log" >&2; exit 1; }
        grep -q '1 passed' "$ADMISSION_ROOT/log"
        grep '^ADMISSION ' "$ADMISSION_ROOT/log" | sed "s/^ADMISSION /$mode,/"
    done
done
