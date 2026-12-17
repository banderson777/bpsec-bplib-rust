"""Regenerate gcm-iv.txt from the public CCSDS vectors with cbor2 and cryptography."""
from pathlib import Path

from cbor2 import dumps, loads
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

root = Path(__file__).parent
vectors = dict(line.split() for line in (root / "ccsds-vectors.txt").read_text().splitlines())
primary, bib, payload = loads(bytes.fromhex(vectors["bib"]))
aes = AESGCM(bytes(range(32)))  # SoftwareCryptoProvider::lab_vector


def sequence(*items):
    return b"".join(map(dumps, items))


def protect(target, number, iv, appended=False):
    header = [12, number, int(target[0] == 1)]
    aad = sequence(7, primary, *target[:3], *header)
    sealed = aes.encrypt(iv, target[4], aad)
    results = [[]] if appended else [[[1, sealed[-16:]]]]
    asb = sequence([target[1]], 2, 1, [2, [10, 0]], [[1, iv], [2, 3], [4, 7]], results)
    return header + [0, asb], target[:4] + [sealed if appended else sealed[:-16]]


def bundle(*blocks):
    return (b"\x9f" + sequence(primary, *blocks) + b"\xff").hex()


if __name__ == "__main__":
    lines = []
    for size in range(8, 17):
        for appended in (False, True):
            iv = bytes([0xa0 + int(appended)]) + bytes(range(1, size))
            blocks = protect(payload, 2, iv, appended)
            layout = "appended" if appended else "detached"
            lines.append(f"{layout}-{size} {bundle(*blocks)}")
    data_bcb, encrypted_data = protect(payload, 3, b"\xb1" * 8)
    bib_bcb, encrypted_bib = protect(bib, 4, b"\xb2" * 16)
    lines.append("combined-8-16 " + bundle(encrypted_bib, data_bcb, bib_bcb, encrypted_data))
    (root / "gcm-iv.txt").write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
