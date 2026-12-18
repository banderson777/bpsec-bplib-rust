"""Replay the native custody study with synchronized and shifted second contacts."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys


EXTREMES = (1, 32768, 65536, 131072, 262144)


def stagger(edges, gap, reverse):
    """Move only the four second lunar contacts, keeping durations and OWLT."""
    for i in range(4):
        slots = edges[10+i, 20+i]
        start, end, delay = slots[1]
        if (start, end) != (12575, 14950):
            raise ValueError("Expected the fixed scale-600 contact plan")
        offset = gap * (3-i if reverse else i)
        if offset < 0 or end+offset > slots[2][0]:
            raise ValueError("Invalid stagger or overlap with contact 3")
        slots[1] = (start+offset, end+offset, delay)


def trials(count, gap, payload_bytes=8192):
    if payload_bytes in EXTREMES:
        for step in (0, gap):
            yield f"after_{count}_{step}_{payload_bytes}_1", step, False
        return
    # Reverse build order for the other schedule. Mirror the entire block
    # and reverse the delayed lanes to balance build and source positions.
    block = [("before", 0), ("after", 0), ("after", gap), ("before", gap)]
    suffix = "" if payload_bytes == 8192 else f"_{payload_bytes}"
    for repeat, order in enumerate((block, reversed(block)), 1):
        for arm, step in order:
            yield f"{arm}_{count}_{step}{suffix}_{repeat}", step, repeat == 2


def separate_trace(source):
    """Keep libtest progress on the supervisor's stdout, away from stderr probes."""
    combined = "stdout=logs[n],stderr=subprocess.STDOUT"
    if source.count(combined) != 1:
        raise ValueError("Unexpected host log wiring")
    return source.replace(combined, "stdout=None,stderr=logs[n]")


def driver(work, payload_bytes=8192):
    """Adapt the existing fixed-phase supervisor in a separate scratch file."""
    code = (work/"session.py").read_text()
    for old, new in [
        ("bytes=8192,hours=hours", f"bytes={payload_bytes},hours=hours"),
        ("scale=600 if total==4096 else 1500", "scale=600"),
        ("    return policies,edges", """    from writer_study import stagger
    stagger(edges, int(label.split('_')[2]), label.endswith('_2'))
    return policies,edges"""),
        ("source=(src/'scenario.py').read_text()", """from writer_study import separate_trace
source=separate_trace((src/'scenario.py').read_text())
marker = '            if len(upstream)>1:'
assert source.count(marker) == 1
source = source.replace(marker, '            if 20 <= n <= 23: env["BP_WRITER_TRACE"]="1"\\n' + marker)"""),
    ]:
        if code.count(old) != 1:
            raise ValueError(old)
        code = code.replace(old, new)
    if payload_bytes in EXTREMES:
        old = "memory_bytes=131072 if total==128 else 393216,db_max_pages=32768"
        assert code.count(old)==1
        code = code.replace(old, "memory_bytes=8388608,db_max_pages=262144")
    return code


def run(work, count, gap, payload_bytes):
    if "writer_probe=1" not in (work/"environment.txt").read_text().splitlines():
        raise ValueError("Build with replay.sh --writers --build-only first")
    for arm in ("before", "after"):
        if sha256((work/(arm+"-host")).read_bytes()).hexdigest() != (work/(arm+".sha256")).read_text().strip():
            raise ValueError("Host fingerprint changed")
    script = work/"writer_session.py"
    script.write_text(driver(work, payload_bytes))
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent))
    env.pop("BP_WRITER_TRACE", None)
    failed = []
    for label, _, _ in trials(count, gap, payload_bytes):
        print("Starting", label, flush=True)
        with (work/(label+".log")).open("x") as log:
            result = subprocess.run([sys.executable, "-B", str(script), label+":32"], env=env,
                                    stdout=log, stderr=subprocess.STDOUT, timeout=540)
        if result.returncode and payload_bytes in EXTREMES:
            # Complete both edge conditions even if one misses the horizon.
            # Restrict diagnostics to aggregate progress and exception class.
            lines = (work/(label+".log")).read_text(errors="replace").splitlines()
            kind = lines[-1].split(":", 1)[0] if lines else ""
            received = [len(list((work/label/f"MOC{i}"/"received").glob("*.bin")))
                        for i in range(1, 5)]
            print(label, kind if kind.isidentifier() else "error", received, flush=True)
            failed.append(label)
            continue
        result.check_returncode()
        print((work/(label+".log")).read_text().splitlines()[-1], flush=True)
    if failed:
        raise RuntimeError(f"Unsuccessful trials: {failed}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--count", type=int, default=4096, help="total bundles per trial")
    parser.add_argument("--payload-bytes", type=int, choices=(8192, 16384, *EXTREMES), default=8192)
    parser.add_argument("--gap-ms", type=int, default=800)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--audit-only", action="store_true")
    mode.add_argument("--run-only", action="store_true")
    args = parser.parse_args()
    if args.count <= 0 or args.count % 4 or not 0 < args.gap_ms <= 3791:
        parser.error("use a positive multiple of four and a gap of 1–3791 ms")
    work = args.work.resolve()
    if not args.audit_only:
        run(work, args.count, args.gap_ms, args.payload_bytes)
    if not args.run_only:
        from writer_audit import audit
        audit(work, args.count, args.gap_ms, args.payload_bytes)
