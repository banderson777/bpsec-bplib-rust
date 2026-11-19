"""Protect a smoke-test bundle using the legacy C BSL endpoint bridge."""

import ctypes
from pathlib import Path
import sys


def protect(library, key_file, bundle_file, output_file):
    """Apply legacy BPSec to a staged fixture and write the protected bundle."""
    bridge = ctypes.CDLL(library)
    bridge.BPLib_BSL_SecurityInit.argtypes = [ctypes.c_void_p]
    bridge.BPLib_BSL_SecurityTransform.argtypes = [
        ctypes.c_bool, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    key = Path(key_file).read_bytes()
    if len(key) != 32 or bridge.BPLib_BSL_SecurityInit(key) != 0:
        raise RuntimeError("legacy BSL could not initialize the staged endpoint key")
    try:
        data = Path(bundle_file).read_bytes()
        output = ctypes.create_string_buffer(17000)
        length = ctypes.c_size_t()
        if bridge.BPLib_BSL_SecurityTransform(True, data, len(data), output, len(output), ctypes.byref(length)):
            raise RuntimeError("legacy BSL could not protect the staged bundle")
        Path(output_file).write_bytes(output.raw[:length.value])
    finally:
        bridge.BPLib_BSL_SecurityClose()


if __name__ == "__main__":
    protect(*sys.argv[1:])
