# SPDX-License-Identifier: Apache-2.0
"""Extract just the two production Windows file helpers for a native test crate."""
from pathlib import Path
import hashlib
import sys

MANIFEST = '''[package]
name = "file-contract"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"

[dependencies]
windows-sys = {version = "=0.52.0", features = ["Win32_Foundation", "Win32_Storage_FileSystem"]}
'''


def extract(root, file, declaration):
    """Select the single Windows implementation including its nested functions."""
    text = (root/file).read_text()
    start = '#[cfg(windows)]\n'+declaration
    if text.count(start)!=1:
        raise ValueError(file)
    i = text.index(start)
    return text[i:text.index('\n}\n',i)+3]


def create(root, out):
    """Write one unmodified and one source-instrumented target for comparison."""
    here = Path(__file__).resolve().parent
    if (here/'sites.csv').read_bytes() != (root/'sites.csv').read_bytes():
        raise ValueError('different site map')
    out.mkdir()
    (out/'src').mkdir()
    (out/'Cargo.toml').write_text(MANIFEST)
    for tree, name in [('rust','original'),('probe','measured')]:
        code = 'use std::{io, path::Path};\n'
        code += extract(root/tree, 'src/relay_store.rs','pub fn publish_new(')
        code += extract(root/tree, 'examples/support/video_sink.rs','fn same_file(')
        if tree=='probe':
            code += (here.parent/'npr7150/complexity/src/runtime.in').read_text()
        code += (here/'windows_tests.rs').read_text()
        (out/(name+'.rs')).write_bytes(code.encode())
        print(hashlib.sha256(code.encode()).hexdigest(), name+'.rs')


if __name__=='__main__':
    create(Path(sys.argv[1]),Path(sys.argv[2]))
