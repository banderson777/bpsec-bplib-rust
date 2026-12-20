"""Pair a C AOS adapter and Rust AOS adapter across a simulated space link.

Each side owns independent frame counters and reassembly state. No data
or keys are written to disk. The only live connection is to the lab driver.
"""
import argparse
import ctypes as ct
from pathlib import Path
import struct
import subprocess


class CAdapter:
    """Call the native C library without sharing any packet parser with Rust."""

    def __init__(self, library, config):
        """Bind native lengths explicitly so the ABI also works on LP64."""
        self.lib = lib = ct.CDLL(str(library.resolve()))
        ptr, size = ct.c_void_p, ct.c_size_t
        lib.BP_AosOpen.argtypes = [ct.c_uint, ct.c_uint, size, ct.c_uint, ct.c_uint32]
        lib.BP_AosOpen.restype = ptr
        lib.BP_AosClose.argtypes = [ptr]
        lib.BP_AosClose.restype = None
        lib.BP_AosEncode.argtypes = lib.BP_AosReceive.argtypes = [ptr, ptr, size, ptr, size]
        lib.BP_AosEncode.restype = size
        lib.BP_AosReceive.restype = ct.c_int
        self.link = lib.BP_AosOpen(*config)
        if not self.link:
            raise ValueError("invalid C channel")
        self.out = ct.create_string_buffer(65536)

    def call(self, op, data=b""):
        """Return wire bytes, empty for incomplete, or None for rejection."""
        fn = self.lib.BP_AosReceive if op == b"D" else self.lib.BP_AosEncode
        n = fn(self.link, None if op == b"I" else bytes(data), len(data), self.out, len(self.out))
        return None if n < 0 or (not n and op != b"D") else self.out[:n]

    def close(self):
        """Release the opaque C channel."""
        self.lib.BP_AosClose(self.link)


class RustAdapter:
    """Keep one native Rust peer alive for all frames on this channel."""

    def __init__(self, binary, config):
        """Use a binary pipe to preserve the frame boundaries being tested."""
        self.child = subprocess.Popen([str(binary.resolve()), *map(str, config)],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def call(self, op, data=b""):
        """Exchange one request. Reject an oversized reply or premature EOF."""
        self.child.stdin.write(struct.pack(">cH", op, len(data)) + data)
        self.child.stdin.flush()
        n, = struct.unpack(">I", self.child.stdout.read(4))
        if n == 0xffffffff:
            return None
        if n > 65536:
            raise ValueError("unbounded adapter result")
        reply = self.child.stdout.read(n)
        if len(reply) != n:
            raise EOFError("short frame adapter result")
        return reply

    def close(self):
        """Require a clean peer exit after closing the input pipe."""
        self.child.stdin.close()
        self.child.stdout.close()
        try:
            if self.child.wait(5):
                raise RuntimeError("Rust frame adapter failed")
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
            raise


class Link:
    """Run each complete EPP datagram through two distinct AOS implementations."""

    def __init__(self, library, binary, size, epi, rust_source, scid=42, vcid=3):
        """Start two counts just below wrap to exercise wrap in live traffic."""
        config = (scid, vcid, size, epi, 0xfffffe)
        c = CAdapter(library, config)
        try:
            rust = RustAdapter(binary, config)
        except Exception:
            c.close()
            raise
        self.adapters = (rust, c) if rust_source else (c, rust)
        self.size = size
        self.packets = [0, 0]
        self.frames = [0, 0]
        self.lost = 0

    def transfer(self, packet, direction, lose=False):
        """Pass each frame to the remote decoder. Enforce exact reconstruction
        or, on a deliberate middle-frame loss, require no packet indication."""
        sender, receiver = self.adapters[direction], self.adapters[1 - direction]
        wire = sender.call(b"E", packet)
        if not wire or len(wire) % self.size or (lose and len(wire) < 3 * self.size):
            raise RuntimeError("bad AOS output or insufficient frames for fault")
        self.frames[direction] += len(wire) // self.size
        result = None
        for start in range(0, len(wire), self.size):
            if lose and start == self.size:
                self.lost += 1
                continue
            out = receiver.call(b"D", wire[start:start + self.size])
            if out is None and not lose:
                raise RuntimeError("rejected clean AOS frame")
            if out:
                if lose or result is not None or start + self.size != len(wire):
                    raise RuntimeError("invalid packet indication")
                result = out
        if not lose:
            if result != packet:
                raise RuntimeError("packet did not survive framing")
            self.packets[direction] += 1
        return result

    def close(self):
        """Release both ends even when one adapter reports an error."""
        try:
            self.adapters[0].close()
        finally:
            self.adapters[1].close()


def exercise(library, binary, epi, size):
    """Check both codecs against each other and exercise invalid continuations."""
    link = Link(library, binary, size, epi, False)
    zone = size - 8

    def check(ok, message):
        """Run protocol checks even under Python optimization."""
        if not ok:
            raise AssertionError(f"EPI {epi}, frame {size}, direction {direction}: {message}")

    def packet(n):
        """Make an exact n-byte valid EPP packet, including the header."""
        h = 2 if n <= 255 else 4
        return bytes([0xe0 | epi << 2 | (1 if h == 2 else 2)]) + n.to_bytes(h-1, "big") + bytes([73])*(n-h)

    try:
        for direction in (0, 1):
            tx, rx = link.adapters[direction], link.adapters[1-direction]
            idle = tx.call(b"I")
            check(idle and idle[6:8] == bytes.fromhex("07 fe") and rx.call(b"D", idle) == b"",
                  "incorrect idle frame")
            for n in (3, zone-1, zone, zone+1, 2*zone, 2*zone+1, 255, 258, 17004, 17104):
                link.transfer(packet(n), direction)
            check(tx.call(b"E", packet(17105)) is None, "accepted oversized packet")
            wrong = bytes([0xe5 if epi == 4 else 0xf1, 3, 0])
            check(tx.call(b"E", wrong) is None, "accepted wrong protocol")
            link.transfer(packet(3*zone), direction, lose=True)
            for index in (5, 6, 7, size-1, None):
                wire = tx.call(b"E", packet(zone+1))
                head, tail = wire[:size], bytearray(wire[size:])
                check(rx.call(b"D", head) == b"", "unexpected first frame result")
                if index is None:
                    tail.pop()
                else:
                    tail[index] ^= 1
                check(rx.call(b"D", tail) is None, f"accepted malformed tail {index}")
                link.transfer(packet(3), direction)
            wire = tx.call(b"E", packet(zone+1))
            head, tail = wire[:size], bytearray(wire[size:])
            check(rx.call(b"D", head) == b"", "unexpected first frame result")
            tail[1] ^= 1
            check(rx.call(b"D", tail) == b"", "unrelated channel affected delivery")
            tail[1] ^= 1
            check(rx.call(b"D", tail) == packet(zone+1), "lost partial packet across channels")
        print(f"PASS EPI {epi}, {size} bytes, both directions, boundary, gap and channel checks")
    finally:
        link.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    for protocol in (1, 4):
        for length in (16, 96, 1024, 2054):
            exercise(args.library, args.binary, protocol, length)
