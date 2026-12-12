"""Build an isolated mixed-node fixture dropping one upstream custody reply.

All edits apply to a new scratch directory. Run only on synthetic lab data.
Never publish the directory, which includes session keys and encrypted frames.
"""
from pathlib import Path
import argparse
from audit_timeout import check_retries, require
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]


def stage(directory):
    """Copy the Rust worker, recording wire snapshots only in the test relay."""
    directory.mkdir(mode=0o700)
    for entry in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(ROOT/entry, directory/entry)
    for entry in ("examples", "src", "tests"):
        shutil.copytree(ROOT/entry, directory/entry)
    app = directory/"examples/cfs_bpnode_app.rs"
    code = app.read_text()
    save = "    let staged = store.with_transit_sequence("
    point = "                Ok(Some(reply))\n            } else {\n                store.stage_transit_custody("
    if code.count(save) != 1 or code.count(point) != 1:
        raise RuntimeError("Review custody probe insertion points")
    code = code.replace(save, '''    // Private lab only. Never run this fixture with mission data.
    static RX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let ordinal = RX.fetch_add(1, Ordering::Relaxed);
    std::fs::write(format!("arrival-{:032x}-{ordinal:04}.bin", u128::from_be_bytes(frame_id)), wire)?;
''' + save)
    app.write_text(code.replace(point, '''                if ordinal == 0 {
                    eprintln!("LAB dropped first upstream CCS after durable acceptance");
                    return Ok(None);
                }
''' + point))


def main():
    """Give either CCS profile two retry periods and require a real reoffer."""
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("integration", "build", "directory"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--port-base", type=int, default=40500)
    parser.add_argument("--ccs-format", choices=("legacy", "ccsds"), default="legacy")
    args = parser.parse_args()
    root = args.directory.resolve()
    root.mkdir(mode=0o700)
    stage(root/"fixture")
    env = dict(os.environ, BPNODE_PAUSE="0", BPNODE_PROFILE="release", BPNODE_STCP="0",
               BPNODE_TCPCL="1")
    cmd = [sys.executable, "-B", str(root/"fixture/examples/compare_native_relay.py"),
           str(args.integration.resolve()), str(args.build.resolve()), "--session-bundles", "32",
           "--segments", "1", "--rust-first", "--timeout", "75", "--ccs-format", args.ccs_format,
           "--port-base", str(args.port_base), "--run-dir", str(root/"experiment")]
    subprocess.run(cmd, env=env, check=True)
    relay = root / "experiment/rust/rust"
    log = (relay / "core.log").read_text(errors="replace")
    require(log.count("LAB dropped first upstream CCS") == 1, "expected exactly one lost reply")
    require("ID reused for different data" not in log, "retry was rejected")
    check_retries(relay, minimum=2)


if __name__ == "__main__":
    main()
