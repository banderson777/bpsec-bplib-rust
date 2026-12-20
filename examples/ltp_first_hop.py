"""First-hop LTP test adapter for native protected custody, loopback only."""
import heapq
import select
import socket
import sqlite3
import threading
import time


def session(packet):
    """Return the raw engine/session SDNV pair, excluding the segment type."""
    ends = 0
    for pos, octet in enumerate(packet[1:21], 1):
        if octet < 128:
            ends += 1
            if ends == 2:
                return packet[1:pos + 1]
    raise ValueError("missing LTP session")


class FirstHop:
    """Delay both directions, lose one data segment and damage reverse CCS.

    The proxy forwards native datagrams without constructing BP, LTP or EPP
    messages. Each direction learns the ephemeral sender from its session.
    """

    def __init__(self, links, encapsulated, delay, ports=(0, 0), *, frames=None, direct=False, disrupt=True):
        """Bind to fixed ports for C mission peers or ephemeral ports for Rust."""
        self.targets = [("127.0.0.1", int(links[i].split(":")[1])) for i in (1, 0)]
        self.sockets = []
        for port in ports:
            sock = socket.socket(type=socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", port))
            self.sockets.append(sock)
        self.frames = frames
        self.direct = direct
        self.disrupt = disrupt
        self.encapsulated = encapsulated
        self.delay = delay
        self.stop = threading.Event()
        self.clean = threading.Event()
        self.acked = set()
        self.reports = {}
        self.repaired = False
        self.lost = False
        self.damaged = 0
        self.error = None
        self.thread = threading.Thread(target=self.forward)
        self.thread.start()

    def address(self, index):
        """Return the proxy address for data (0) or reverse signals (1)."""
        return f"127.0.0.1:{self.sockets[index].getsockname()[1]}"

    def close(self):
        """Join the adapter before disposing of the temporary cFE directories."""
        self.stop.set()
        self.thread.join()
        for sock in self.sockets:
            sock.close()
        if self.frames:
            self.frames.close()
        if self.error:
            raise self.error

    def forward(self):
        """Use one monotonic event queue for delay, without serializing packets."""
        queue = []
        origins = {}
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                while queue and queue[0][0] <= now:
                    _, i, packet, target = heapq.heappop(queue)
                    self.sockets[i].sendto(packet, target)
                for sock in select.select(self.sockets, [], [], 0.005)[0]:
                    i = self.sockets.index(sock)
                    packet, peer = sock.recvfrom(65535)
                    if self.direct:
                        # Connected EPP sockets require the reciprocal proxy
                        # port. Ignore unrelated traffic on the lab ports.
                        if peer == self.targets[1-i]:
                            data = self.frames.transfer(packet, i)
                            self.sockets[1-i].sendto(data, self.targets[i])
                        continue
                    offset = (1 << (packet[0] & 3)) if self.encapsulated else 0
                    key = (i, session(packet[offset:]))
                    kind = packet[offset]
                    target = self.targets[i]
                    # Reports and cancel acknowledgments travel opposite
                    # the engine which originated this LTP session.
                    direction = 1 - i if peer == target else i
                    if peer == target:
                        if not i and kind == 8:
                            self.reports[key] = self.reports.get(key, 0) + 1
                        target = origins[key]
                    else:
                        origins[key] = peer
                        if not i:
                            if self.disrupt and kind == 0 and not self.lost:
                                self.lost = True
                                if self.frames:
                                    self.frames.transfer(packet, direction, lose=True)
                                continue
                            if kind == 1:
                                self.repaired = True
                            if kind == 9:
                                self.acked.add(key)
                            if any(bytes([b]) * 64 in packet for b in (1, 2, 3)):
                                raise AssertionError("plaintext payload in first-hop LTP traffic")
                        elif self.disrupt and kind == 3 and not self.clean.is_set():
                            # The fixture's single-segment CCS carries one 64-byte
                            # BIB result. Change the MAC itself, preserving the
                            # original payload, BP syntax and all link headers.
                            tag = bytes.fromhex("81 81 82 01 58 40")
                            pos = packet.index(tag, offset) + len(tag)
                            if len(packet) < pos + 64:
                                raise ValueError("truncated BIB result")
                            packet = packet[:pos] + bytes([packet[pos] ^ 1]) + packet[pos + 1:]
                            self.damaged += 1
                    if self.frames:
                        packet = self.frames.transfer(packet, direction)
                    heapq.heappush(queue, (time.monotonic() + self.delay, i, packet, target))
        except Exception as exc:
            self.error = exc

    def retained(self, work, log_text):
        """Require live offers after link success and rejected BP responses."""
        if self.error:
            raise self.error
        if not (self.repaired and self.damaged and len(self.acked) >= 3 and
                sum(self.reports.values()) >= 4 and
                "packet custody response:" in log_text(work / "source") and
                "EPP test completed three messages" in log_text(work / "destination")):
            return False
        self.check_source(work / "source" / "rust-bpnode.db", 3)
        self.clean.set()
        return True

    @staticmethod
    def check_source(path, count):
        """A link receipt must leave every unacknowledged BP offer intact."""
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            row = db.execute("""SELECT count(frame),
                (SELECT count(*) FROM custody_retry),
                (SELECT count(*) FROM custody_offer_peers),
                (SELECT count(*) FROM custody_protected_wire) FROM records""").fetchone()
        finally:
            db.close()
        if row != (count,) * 4:
            raise AssertionError(f"premature custody release {row}")
        print(f"Retained {row} after selective repair and rejected CCS, restoring return path")
