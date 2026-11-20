"""Independent CBOR, HMAC, and AES-GCM peer for the native combined fixture."""

import argparse
from io import BytesIO
import hmac
from pathlib import Path
import secrets
import socket
import struct
import time

import cbor2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SOURCE = [2, [10, 0]]
DESTINATION = [2, [50, 1]]
PAYLOAD = b"native cFE full-scope payload BIB"
BIB_HEADER = [11, 2, 0, 0]
PAYLOAD_HEADER = [1, 1, 0, 0]
PAYLOAD_BCB = [12, 3, 1, 0]
BIB_BCB = [12, 4, 0, 0]
LIMIT = 1024


def require(condition, message):
    """Reject a wire mismatch even when Python assertions are disabled."""
    if not condition:
        raise ValueError(message)


def encode_sequence(items):
    """Encode adjacent deterministic CBOR items without an enclosing array."""
    return b"".join(cbor2.dumps(item, canonical=True) for item in items)


def decode_sequence(data, count):
    """Decode an exact sequence and check its deterministic representation."""
    stream = BytesIO(data)
    decoder = cbor2.CBORDecoder(stream)
    items = [decoder.decode() for _ in range(count)]
    require(encode_sequence(items) == data, "noncanonical or trailing CBOR")
    return items


def crc32c(data):
    """Calculate the Castagnoli checksum and encode it in network byte order."""
    state = 0xFFFFFFFF
    for byte in data:
        state ^= byte
        for _ in range(8):
            state = (state >> 1) ^ (0x82F63B78 if state & 1 else 0)
    return struct.pack("!I", state ^ 0xFFFFFFFF)


def protected_input(primary, target, security):
    """Build the full-scope prefix shared by the HMAC and AEAD inputs."""
    return encode_sequence([7, primary, *target[:3], *security[:3]])


def protect_target(cipher, primary, target, security, data, iv):
    """Encrypt a single target and encode its AES-GCM security parameters."""
    encrypted = cipher.encrypt(iv, data, protected_input(primary, target, security))
    asb = [[target[1]], 2, 1, SOURCE, [[1, iv], [2, 3], [4, 7]], [[[1, encrypted[-16:]]]]]
    return encrypted[:-16], [*security, encode_sequence(asb)]


def unprotect_target(cipher, primary, target, security, block):
    """Validate a BCB, then authenticate and decrypt its expected target."""
    require(block[:4] == security and len(block) == 5, "unexpected BCB header")
    targets, context, flags, source, parameters, results = decode_sequence(block[4], 6)
    require((targets, context, flags, source) == ([target[1]], 2, 1, SOURCE), "unexpected BCB context")
    iv = parameters[0][1]
    tag = results[0][0][1]
    require(
        len(iv) == 12 and parameters == [[1, iv], [2, 3], [4, 7]]
        and len(tag) == 16 and results == [[[1, tag]]],
        "unexpected BCB parameters or results",
    )
    data = cipher.decrypt(iv, target[4] + tag, protected_input(primary, target, security))
    return iv, data


def seal(integrity_key, cipher):
    """Construct a fresh protected bundle independently of the Rust codec."""
    timestamp = time.time_ns() // 1_000_000 - 946_684_800_000
    primary = [7, 0, 2, DESTINATION, SOURCE, SOURCE, [timestamp, 0], 60_000, bytes(4)]
    primary[-1] = crc32c(cbor2.dumps(primary, canonical=True))
    ippt = protected_input(primary, PAYLOAD_HEADER, BIB_HEADER) + cbor2.dumps(PAYLOAD)
    signature = hmac.digest(integrity_key, ippt, "sha512")
    bib = encode_sequence([[1], 1, 1, SOURCE, [[1, 7], [3, 7]], [[[1, signature]]]])
    payload_iv, bib_iv = secrets.token_bytes(12), secrets.token_bytes(12)
    require(payload_iv != bib_iv, "random IV collision")
    payload, payload_bcb = protect_target(cipher, primary, PAYLOAD_HEADER, PAYLOAD_BCB, PAYLOAD, payload_iv)
    encrypted_bib, bib_bcb = protect_target(cipher, primary, BIB_HEADER, BIB_BCB, bib, bib_iv)
    return b"\x9f" + encode_sequence(
        [primary, [*BIB_HEADER, encrypted_bib], payload_bcb, bib_bcb, [*PAYLOAD_HEADER, payload]]
    ) + b"\xff"


def open_bundle(wire, integrity_key, cipher):
    """Verify the Rust wire form and both security layers before delivering data."""
    require(wire.startswith(b"\x9f") and wire.endswith(b"\xff"), "unexpected BPv7 framing")
    primary, bib, payload_bcb, bib_bcb, payload = decode_sequence(wire[1:-1], 5)
    require(primary[:6] == [7, 0, 2, DESTINATION, SOURCE, SOURCE], "unexpected primary fields")
    require(len(primary) == 9, "unexpected primary length")
    require(primary[-1] == crc32c(cbor2.dumps([*primary[:-1], bytes(4)])), "invalid primary CRC-32C")
    require(len(bib) == 5 and bib[:4] == BIB_HEADER, "unexpected BIB header")
    require(len(payload) == 5 and payload[:4] == PAYLOAD_HEADER, "unexpected payload header")
    payload_iv, plain = unprotect_target(cipher, primary, payload, PAYLOAD_BCB, payload_bcb)
    bib_iv, decoded_bib = unprotect_target(cipher, primary, bib, BIB_BCB, bib_bcb)
    require(payload_iv != bib_iv, "combined BCBs reused an IV")
    fields = decode_sequence(decoded_bib, 6)
    require(fields[:5] == [[1], 1, 1, SOURCE, [[1, 7], [3, 7]]], "unexpected BIB context")
    ippt = protected_input(primary, payload, bib) + cbor2.dumps(plain)
    signature = hmac.digest(integrity_key, ippt, "sha512")
    require(len(fields[5]) == 1 and len(fields[5][0]) == 1, "unexpected BIB results")
    identifier, received = fields[5][0][0]
    require(identifier == 1 and hmac.compare_digest(received, signature), "invalid BIB HMAC")
    require(plain == PAYLOAD, "unexpected authenticated payload")
    return plain


def receive_frame(peer):
    """Read one bounded STCP frame from the loopback peer."""
    with peer.makefile("rb") as stream:
        header = stream.read(4)
        require(len(header) == 4, "incomplete STCP header")
        size, = struct.unpack("!I", header)
        require(0 < size <= LIMIT, "invalid STCP length")
        payload = stream.read(size)
        require(len(payload) == size, "incomplete STCP payload")
    return payload


def send_frame(peer, data):
    """Write a complete STCP frame."""
    peer.sendall(struct.pack("!I", len(data)) + data)


def run(role, integrity_path, encryption_path, address):
    """Exchange a reference bundle or receipt with a native Rust cFE task."""
    integrity_key = integrity_path.read_bytes()
    encryption_key = encryption_path.read_bytes()
    require(len(integrity_key) == 64 and len(encryption_key) == 32, "unexpected fixture key length")
    cipher = AESGCM(encryption_key)
    if role == "destination":
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(12)
            print(f"BIB destination listening on 127.0.0.1:{listener.getsockname()[1]}", flush=True)
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(8)
                payload = open_bundle(receive_frame(peer), integrity_key, cipher)
                send_frame(peer, payload)
        print("Python reference verified both BCBs and the BIB")
    else:
        host, port = address.rsplit(":", 1)
        require(host == "127.0.0.1", "expected a loopback destination")
        with socket.create_connection((host, int(port)), timeout=8) as peer:
            send_frame(peer, seal(integrity_key, cipher))
            require(receive_frame(peer) == PAYLOAD, "native cFE did not deliver the reference payload")
        print("Python reference received the payload verified by native cFE")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["source", "destination"])
    parser.add_argument("integrity_path", type=Path)
    parser.add_argument("encryption_path", type=Path)
    parser.add_argument("address", nargs="?")
    options = parser.parse_args()
    run(options.role, options.integrity_path, options.encryption_path, options.address)
