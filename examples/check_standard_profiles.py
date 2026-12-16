"""Cross-check both strict endpoint services with independent test keys on loopback hosts."""
import argparse
import ctypes
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    """Use the C reference encoder, compiled BSL bridge and separate Rust CLI processes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("integration", type=Path)
    parser.add_argument("library", type=Path)
    parser.add_argument("cli", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.integration.resolve() / "demo"))
    from bsl_reference_peer import fields, standard_vectors
    from test_hdtn_ground import clear_blocks, transform
    import cbor2

    if not __debug__:
        raise RuntimeError("run without Python optimization so all assertions execute")
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/ccsds-vectors.txt"
    vectors = dict(line.split() for line in fixture.read_text().splitlines())
    assert vectors == standard_vectors(), "independent oracle and Rust fixture diverged"
    plain = bytes.fromhex(vectors["plain"])
    lib = ctypes.CDLL(str(args.library.resolve()))
    ptr = ctypes.c_void_p
    lib.BPLib_BSL_SecurityInitProfile.argtypes = [ptr, ptr, ctypes.c_uint32, ctypes.c_bool]
    lib.BPLib_BSL_SecurityTransform.argtypes = [
        ctypes.c_bool, ptr, ctypes.c_size_t, ptr, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        key_path = folder / "key"
        source = folder / "input"

        def rust(action, data, success=True):
            """Start a fresh process and require failed opens to leave no output."""
            source.write_bytes(data)
            output = folder / "output"
            output.unlink(missing_ok=True)
            result = subprocess.run([args.cli.resolve(), action, key_path, source, output],
                                    capture_output=True, timeout=10)
            if not success:
                assert result.returncode == 1 and not output.exists(), result.stderr
                return None
            assert result.returncode == 0, result.stderr
            return output.read_bytes()

        for label, seal, accept, aes, mac in [
            ("bib", "sign", "verify", None, bytes(range(64, 128))),
            ("bcb", "protect", "unprotect", bytes(range(32)), None),
        ]:
            key_path.write_bytes(aes or mac)
            assert lib.BPLib_BSL_SecurityInitProfile(aes, mac, 0, False) == 0
            try:
                nonces = set()
                for _ in range(8):
                    c_wire = transform(lib, True, plain)
                    rust_wire = rust(seal, plain)
                    assert clear_blocks(rust(accept, c_wire)) == clear_blocks(plain)
                    assert clear_blocks(transform(lib, False, rust_wire)) == clear_blocks(plain)
                    for wire in (c_wire, rust_wire):
                        if mac:
                            assert wire.hex() == vectors[label]
                        else:
                            params = dict(fields(cbor2.loads(wire)[1][4])[4])
                            assert len(params[1]) == 12 and params[1] not in nonces
                            nonces.add(params[1])
                # Reject the other service, a missing operation and a changed target byte.
                other = bytes.fromhex(vectors["bib" if aes else "bcb"])
                bad = bytearray(c_wire)
                bad[-2] ^= 1
                for invalid in (other, plain, bytes(bad)):
                    rust(accept, invalid, False)
                    assert transform(lib, False, invalid) is None
                print(f"{label}: 8 exchanges each way, {len(nonces)} distinct IVs, negatives passed")
            finally:
                lib.BPLib_BSL_SecurityClose()


if __name__ == "__main__":
    main()
