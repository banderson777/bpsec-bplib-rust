"""Exercise the BIB application task through a host executable on loopback."""
import argparse
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def exchange(executable, env, overrides, expected_error=None):
    destination = subprocess.Popen(
        [executable], env=dict(env, RUST_BPSEC_BIB_ROLE="destination"),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        announcement = destination.stdout.readline().strip()
        address = re.fullmatch(r"BIB destination listening on (127\.0\.0\.1:\d+)", announcement)
        require(address, f"Unexpected announcement {announcement!r}")
        role = "source-expect-rejection" if expected_error else "source"
        source_env = dict(env, RUST_BPSEC_BIB_ROLE=role, RUST_BPSEC_BIB_PEER=address[1])
        source_env.update(overrides)
        source = subprocess.run([executable], env=source_env, capture_output=True,
                                timeout=12, text=True, check=True)
        output, error = destination.communicate(timeout=12)
        delivered = "BIB destination delivered the verified payload" in output
        if expected_error:
            require(destination.returncode != 0 and expected_error in error,
                    f"Expected {expected_error!r}, received {error!r}")
            require(not delivered and "received no payload after rejection" in source.stdout,
                    "Rejected bundle reached the application")
        else:
            require(destination.returncode == 0 and delivered, error or "No delivery")
            require("received the verified payload" in source.stdout, "Missing receipt")
    finally:
        if destination.poll() is None:
            destination.kill()
        destination.wait()
        destination.stdout.close()
        destination.stderr.close()


def verify(executable, root):
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUST_BPSEC_")}
    bib = "RUST_BPSEC_BIB_KEY_FILE"
    bcb = "RUST_BPSEC_BCB_KEY_FILE"

    def fixture(name, size):
        path = root / name
        path.write_bytes(secrets.token_bytes(size))
        return str(path)

    env[bib] = str(root / "missing")
    for label, size, reason in [
        (bib, None, "key file unavailable"),
        (bib, 63, "short or unreadable key"),
        (bib, 65, "invalid key file length"),
        (bcb, 31, "short or unreadable key"),
        (bcb, 33, "invalid key file length"),
    ]:
        config = dict(env, RUST_BPSEC_BIB_ROLE="destination")
        if label == bcb:
            config[bib] = fixture("valid", 64)
        if size:
            config[label] = fixture("bad", size)
        result = subprocess.run([executable], env=config, capture_output=True, timeout=5, text=True)
        require(result.returncode and reason in result.stderr and "listening" not in result.stdout,
                f"Unexpected provisioning result for {label} size {size}")
    print("PASS Missing or malformed files rejected before listening")
    env[bib] = fixture("integrity", 64)
    for combined in (False, True):
        if combined:
            env["RUST_BPSEC_EXPERIMENTAL_COMBINED"] = "1"
            env[bcb] = fixture("encryption", 32)
        exchange(executable, env, {})
        exchange(executable, env, {bib: fixture("wrong-mac", 64)}, "BIB payload authentication failed")
        if combined:
            exchange(executable, env, {bcb: fixture("wrong-aes", 32)}, "combined BCB authentication failed")
        print("PASS", "Combined BIB/BCB" if combined else "BIB", "delivery and wrong-key rejection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bpsec-host-") as directory:
        verify(args.executable.resolve(strict=True), Path(directory))
