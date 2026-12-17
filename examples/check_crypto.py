"""Run the Rust crypto checks and native Linux cFE exercises from one command."""
import argparse
from collections import deque
import contextlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT.parent


def readable(path):
    """A cloud placeholder can exist without being readable from WSL."""
    try:
        with path.open("rb") as stream:
            return bool(stream.read(1))
    except OSError:
        return False


def native_paths(build):
    """Use only artifacts from the same native build unless explicitly overridden."""
    core = build / "install/cpu1/core-cpu1"
    apps = build / "cfs/native/default/apps"
    for app in ("sample_app", "sch_lab", "bpnode"):
        flags = apps / app / "CMakeFiles" / f"{app}.dir" / "flags.make"
        if readable(flags):
            return core, flags
    return core, None


def select_native(args, report):
    """Prefer the operator's explicit paths, then the documented Linux checkout."""
    home = Path.home()
    if args.legacy or args.build or args.core:
        legacy = args.legacy or LEGACY
        build = args.build or legacy / "build/native"
        core, flags = (args.core, args.flags) if args.core else native_paths(build)
        if flags and readable(flags) and readable(core):
            return legacy, build, core, flags
        report(f"Unreadable core or flags under {build}")
        return None

    roots = [home / "src", home, home / "source", home / "work", home / "projects"]
    projects = [root / "bpsec-bplib-integration" for root in roots]
    if os.environ.get("BPSEC_WORKSPACE"):
        projects.insert(0, Path(os.environ["BPSEC_WORKSPACE"]))
    for legacy in [*projects, LEGACY]:
        if not legacy.is_dir():
            continue
        build = legacy / "build/native"
        if os.environ.get("BPSEC_BUILD") and legacy == projects[0]:
            build = Path(os.environ["BPSEC_BUILD"])
        core, flags = native_paths(build)
        if flags and readable(core):
            return legacy, build, core, flags
        report(f"No readable core and flags in {build}")
    # Report hints for alternate checkouts without executing another tree.
    for root in roots:
        for candidate in sorted(root.glob("*bpsec*/demo/five_node.py")):
            report(f"Legacy checkout candidate {candidate.parents[1]}")
        for pattern in ("*c[Ff][Ss]*/build/exe/cpu1/core-cpu1",
                        "*bpsec*/build/*/install/cpu1/core-cpu1",
                        "*bpsec*/install/cpu1/core-cpu1"):
            for candidate in sorted(root.glob(pattern)):
                report(f"Native core candidate {candidate}")
    return None


def stage_evidence(stage, report):
    """Include bounded process diagnostics, never key files or bundle data."""
    if not stage or not stage.is_dir():
        return
    for name in ("source.log", "node2.log", "node3.log", "node4.log", "node5.log",
                 "rust-to-reference/destination.log", "rust-to-reference/source.log",
                 "reference-to-rust/destination.log", "reference-to-rust/source.log"):
        path = stage / name
        if not path.is_file() or path.is_symlink():
            continue
        relevant = deque(maxlen=28)
        with path.open(errors="replace") as stream:
            for line in stream:
                if re.search(r"DEMO |error|failed|fault|warn|exception|reject|BIB |Rust |Traceback|timeout",
                             line, re.IGNORECASE):
                    relevant.append(re.sub(r"[A-Fa-f0-9]{32,}", "[hex omitted]", line.strip()[:300]))
        report(f"Diagnostics {name}")
        for line in relevant:
            report(line)


def reference_python(legacy, env, check, report, stack, prepare):
    """Prefer an installed peer. Only install wheels with explicit opt-in."""
    probe = "import cbor2; from cryptography.hazmat.primitives.ciphers.aead import AESGCM"
    for python in (Path(sys.executable), legacy / ".venv/bin/python3"):
        if not python.is_file():
            continue
        test = subprocess.run([python, "-c", probe], env=env, capture_output=True, text=True)
        if not test.returncode:
            report(f"Reference interpreter {python}")
            return python
        report(test.stderr.strip().splitlines()[-1] if test.stderr else "Python import failed")
    if prepare:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="bpsec-peer-")))
        if check("Temporary reference environment", sys.executable, "-m", "venv", tmp):
            python = tmp / "bin/python3"
            if check("Reference packages", python, "-m", "pip", "install", "--only-binary=:all:",
                     "--disable-pip-version-check", "cbor2", "cryptography"):
                return python
    return None


def run_suite(args, log, stack):
    failures = []
    env = os.environ.copy()
    # Keep Linux objects out of the Windows checkout and reuse the Cargo cache.
    if sys.platform.startswith("linux"):
        env.setdefault("CARGO_TARGET_DIR", str(Path.home() / ".cache/bpsec-crypto/target"))
        rust_bin = Path.home() / ".cargo/bin"
        if not shutil.which("cargo") and (rust_bin / "cargo").is_file():
            env["PATH"] = str(rust_bin) + os.pathsep + env.get("PATH", "")
    for name in list(env):
        if name.startswith(("RUST_BPSEC_", "RUST_TCPCL_", "RUST_STCP_")):
            env.pop(name)

    def report(line):
        print(line, flush=True)
        print(line, file=log, flush=True)

    def fail(label, detail):
        failures.append(label)
        report(f"FAIL {label} ({detail})")

    def check(label, *cmd):
        report(f"\n--- {label} ---")
        stage = None
        try:
            with subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, errors="replace") as proc:
                for line in proc.stdout:
                    report(line.rstrip())
                    if line.startswith("Evidence directory: "):
                        stage = Path(line.strip().split(": ", 1)[1])
                code = proc.wait()
        except OSError as exc:
            fail(label, exc)
            return False
        if code:
            fail(label, f"exit {code}")
            stage_evidence(stage, report)
        else:
            report(f"PASS {label}")
        return code == 0

    report(f"{platform.system()} {platform.release()} {platform.machine()}")
    report(f"Source {ROOT}")
    if not args.interop_only:
        check("Rust version", "rustc", "--version")
        cargo = ("cargo", "test", "--workspace", "--locked", "--no-fail-fast")
        check("Software provider", *cargo, "--all-targets")
        check("Device interfaces", *cargo, "--all-targets", "--no-default-features")
        check("Opaque handle compile checks", *cargo, "--doc")
        check("Clippy", "cargo", "clippy", "--locked", "--workspace", "--all-targets",
              "--", "-D", "warnings")
        check("Application static library", "cargo", "build", "--locked", "--example", "cfs_stcp_app")

        if check("Host task build", "cargo", "build", "--locked", "--example", "host_bib"):
            target = Path(env.get("CARGO_TARGET_DIR", "target"))
            host = ROOT / target / "debug/examples" / ("host_bib.exe" if os.name == "nt" else "host_bib")
            check("Host task exchange", sys.executable, "examples/check_host_bib.py", host)

    if not args.host_only:
        if not sys.platform.startswith("linux"):
            fail("Native cFE", "run under Linux or use --host-only")
        else:
            native = select_native(args, report)
            if not native:
                fail("Native cFE", "supply --legacy and --build, or --core and --flags")
            else:
                legacy, build, core, flags = (p.resolve() for p in native)
                report(f"Core {core}\nFlags {flags}")
                env["BPSEC_ARCHIVE_DIR"] = env["CARGO_TARGET_DIR"]
                if not args.interop_only:
                    for mode in ("", "combined"):
                        check("cFE " + (mode or "integrity"), "bash", "examples/check_cfs_bib.sh",
                              core, flags, *([mode] if mode else []))
                python = reference_python(legacy, env, check, report, stack, args.prepare_peer)
                if python:
                    env["BPSEC_REFERENCE_PYTHON"] = str(python)
                    check("cFE combined-reference", "bash", "examples/check_cfs_bib.sh",
                          core, flags, "combined-reference")
                else:
                    fail("cFE combined-reference", "install cbor2 and cryptography or use --prepare-peer")
                for mode in (("baseline",) if args.interop_only else ("baseline", "wrong-key")):
                    check("Five nodes " + mode, "bash", "examples/check_bpsec_five_node.sh",
                          legacy, build, str(args.port_base), core, flags, mode)

    report("\n" + ("Failed checks: " + ", ".join(failures) if failures else
                   "All requested checks passed"))
    return int(bool(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--interop-only", action="store_true",
                       help="run the independent cFE exchange and five-node delivery")
    parser.add_argument("--prepare-peer", action="store_true",
                        help="if missing, install cbor2 and cryptography into a temporary venv")
    modes.add_argument("--host-only", action="store_true", help="omit the native cFE runtime")
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--build", type=Path, help="legacy native build, default LEGACY/build/native")
    parser.add_argument("--core", type=Path)
    parser.add_argument("--flags", type=Path)
    parser.add_argument("--port-base", type=int, default=38700)
    args = parser.parse_args()
    if bool(args.core) != bool(args.flags):
        parser.error("--core and --flags must be supplied together")
    if not 1024 <= args.port_base <= 65530:
        parser.error("port base must be in 1024..65530")
    destination = ROOT / "target"
    destination.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                                     prefix="crypto-check-", suffix=".log", dir=destination) as log:
        print(f"Validation log {log.name}", flush=True)
        with contextlib.ExitStack() as stack:
            return run_suite(args, log, stack)


if __name__ == "__main__":
    sys.exit(main())
