#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compare uninstrumented CLI and storage behavior on real Cargo variants.
set -euo pipefail
umask 077
out=$(realpath "${1:?qualification directory}")
work=$out/capabilities
mkdir "$work"
cd "$out/rust"
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=$work/target
for variant in reduced primary; do
    flags=(--no-default-features --features software,stcp)
    if [[ $variant == primary ]]; then flags=(--features epp,ltp,spp,pq); fi
    cargo build --offline --locked --bin custody_node "${flags[@]}"
    cp "$CARGO_TARGET_DIR/debug/custody_node" "$work/$variant"
done
cd "$work"
python3 - <<'PY' >capabilities.csv
from pathlib import Path
import csv
import sqlite3
import subprocess
import sys

Path("input").write_bytes(b"storage profile")
out = csv.writer(sys.stdout,lineterminator="\n")
out.writerow(["build","pause_help","role","override","created","reopened","integrity"])
for build in ("reduced","primary"):
    exe = "./"+build
    usage = subprocess.run([exe],env={},capture_output=True,text=True,timeout=10)
    pause = "[PAUSE_CONFIG]" in usage.stderr
    if usage.returncode!=1 or "usage: custody_node" not in usage.stderr or pause!=(build=="primary"):
        raise ValueError(usage)
    for case,role in enumerate(("","relay","source","destination","unknown","relay")):
        name = f"{build}-{case}.db"
        settings = {"RUST_BPNODE_LTP_ROLE":role} if role else {}
        if case==5:
            settings["RUST_BPNODE_DB_CREATE_PAGE_BYTES"]="2048"
        sizes = []
        for seq,env in enumerate((settings,{"RUST_BPNODE_DB_CREATE_PAGE_BYTES":"4096"}),1):
            subprocess.run([exe,"enqueue",name,f"{seq:032x}","input"],env=env,check=True,timeout=10)
            db = sqlite3.connect(f"file:{name}?mode=ro",uri=True)
            try:
                sizes.append(db.execute("PRAGMA page_size").fetchone()[0])
                if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
                    raise ValueError(name)
            finally:
                db.close()
        if not role:
            default=sizes[0]
        expected = 2048 if case==5 else (
            1024 if build=="primary" and role in ("relay","source","destination") else default)
        if sizes!=[expected,expected]:
            raise ValueError((name,sizes,expected))
        out.writerow([build,int(pause),role,settings.get("RUST_BPNODE_DB_CREATE_PAGE_BYTES",""),*sizes,"ok"])
PY
cat capabilities.csv
