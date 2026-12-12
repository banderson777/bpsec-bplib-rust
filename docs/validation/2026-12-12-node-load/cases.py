"""Measure the compiled Rust cases serially on Linux and reject inventory drift.

Run at repository root. Timing includes launching each test executable and
all child fixtures. Ignored cases require their own supervisors.
"""
import csv
import json
from pathlib import Path
import re
import resource
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parents[3]


def discover(flags):
    """Use Cargo's exact artifacts and libtest names, including ignored tests."""
    command = ["cargo", "test", "--locked", "--release", "--no-run",
               "--message-format=json", *flags]
    build = sp.check_output(command, cwd=ROOT, text=True)
    for artifact in map(json.loads, build.splitlines()):
        if not artifact.get("executable") or not artifact["profile"]["test"]:
            continue
        exe = artifact["executable"]
        target = str(Path(artifact["target"]["src_path"]).relative_to(ROOT))

        def names(*extra):
            listing = sp.check_output([exe, "--list", *extra], text=True)
            return {line[:-6] for line in listing.splitlines() if line.endswith(": test")}

        ignored = names("--ignored")
        for name in sorted(names()):
            yield target, name, name in ignored, exe


def measure(command):
    """Run one case under a deadline and account for the reaped child tree."""
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic_ns()
    result = sp.run(command, stdout=sp.PIPE, stderr=sp.STDOUT, text=True,
                    cwd=ROOT, timeout=90)
    elapsed = time.monotonic_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = after.ru_utime - before.ru_utime + after.ru_stime - before.ru_stime
    if result.returncode:
        raise RuntimeError(result.stdout[-2000:])
    return round(elapsed / 1e6, 3), round(cpu * 1000, 3), result.stdout


def run(destination):
    """Take the union of default and TCPCL-only cases without counting child logs."""
    registered = {}
    for mode, flags in [("default", ["--all-targets"]),
                        ("tcpcl-batch", ["--no-default-features", "--features",
                                         "tcpcl,handoff-batching", "--example", "cfs_bpnode_app"])]:
        for target, name, ignored, exe in discover(flags):
            registered.setdefault((target, name), (mode, ignored, exe))
    source = {}
    for folder in ("examples", "tests", "src"):
        for file in sorted((ROOT / folder).rglob("*.rs")):
            text = file.read_text()
            for match in re.finditer(r"#\[test\][^{}]*?fn\s+(\w+)", text):
                key = match[1]
                if key in source:
                    raise ValueError(f"Duplicate short name {key}. Qualify the case mapping.")
                source[key] = (str(file.relative_to(ROOT)), text.count("\n", 0, match.start(1))+1)
    compiled = {name.split("::")[-1] for _, name in registered}
    if len(compiled) != len(registered) or compiled != set(source):
        raise RuntimeError(("Update the case inventory", compiled ^ set(source)))
    manual = ROOT / "TEST-CASES.md"
    if manual.exists():
        for case in compiled:
            if f"[`{case}`]" not in manual.read_text():
                raise RuntimeError(f"Document the new test {case}")
    with destination.open("x", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["target", "test", "source", "line", "build", "result",
                         "elapsed_ms", "cpu_ms"])
        for (target, name), (mode, ignored, exe) in sorted(registered.items()):
            key = name.split("::")[-1]
            elapsed = cpu = ""
            if not ignored:
                elapsed, cpu, output = measure([exe, "--exact", name, "--test-threads=1"])
                if "test result: ok. 1 passed; 0 failed" not in output:
                    raise RuntimeError((target, name, output[-1000:]))
            writer.writerow([target, name, *source[key], mode, "external" if ignored else "pass",
                             elapsed, cpu])
            stream.flush()
        print(f"{len(registered)} Rust cases inventoried")
        geometry = "examples/constellation/test_geometry.py"
        for name in sorted(re.findall(r"def (test_\w+)\(", (ROOT / geometry).read_text())):
            case = "GeometryTests." + name
            elapsed, cpu, output = measure([sys.executable, geometry, case])
            if "Ran 1 test" not in output or "OK" not in output:
                raise RuntimeError(output)
            writer.writerow([geometry, case, geometry, "", "python", "pass", elapsed, cpu])


if __name__ == "__main__":
    run(Path(sys.argv[1]))
