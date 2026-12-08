"""Discrete-event network simulator: virtual clock, per-link latency, attacker filters, relays."""
import heapq
import itertools


class Network:
    def __init__(self):
        self.now = 0.0
        self._q = []
        self._seq = itertools.count()
        self.nodes = {}            # address -> handler(src, dst, data)
        self.filters = []          # fn(src, dst, data) -> bytes | None (None = drop)
        self.trace = []            # (time, src, dst, len, data) of every packet that was delivered
        self.sent_to = {}          # dst -> total bytes attempted (for amplification checks)
        self.latency = lambda src, dst: 0.010

    def register(self, addr, handler):
        self.nodes[addr] = handler

    def send(self, src, dst, data):
        self.sent_to[dst] = self.sent_to.get(dst, 0) + len(data)
        heapq.heappush(self._q, (self.now + self.latency(src, dst), next(self._seq), src, dst, data))

    def inject(self, src, dst, data, delay=0.0):
        """Attacker injection: bypasses filters (attacker controls its own packets)."""
        heapq.heappush(self._q, (self.now + delay, next(self._seq), src, dst, data))

    def _deliver(self, src, dst, data):
        for f in self.filters:
            data = f(src, dst, data)
            if data is None:
                return
        self.trace.append((self.now, src, dst, len(data), data))
        h = self.nodes.get(dst)
        if h:
            h(src, dst, data)

    def run_until(self, t_end, tickers=(), tick=0.1):
        next_tick = self.now
        while True:
            t_evt = self._q[0][0] if self._q else float("inf")
            if next_tick <= t_evt and next_tick <= t_end:
                self.now = next_tick
                for t in tickers:
                    t(self.now)
                next_tick = round(next_tick + tick, 6)
                continue
            if t_evt > t_end:
                self.now = t_end
                return
            t, _, src, dst, data = heapq.heappop(self._q)
            self.now = t
            self._deliver(src, dst, data)


class Relay:
    """TURN-like relay. Clients send ('SEND', dst, data) to the relay server address; the relay forwards
    from the client's relayed address. Packets arriving at a relayed address are wrapped and sent to the client.
    The relay logs everything it sees, for metadata analysis."""

    def __init__(self, net, relay_id, server_addr, tamper=None):
        self.net, self.relay_id, self.server = net, relay_id, server_addr
        self.alloc = {}            # relayed addr -> client addr
        self.by_client = {}        # client addr -> relayed addr
        self.log = []              # (time, direction, from, to, bytes)
        self.tamper = tamper       # fn(data)->data|None
        self.dropping = False
        self._port = itertools.count(40001)
        net.register(server_addr, self._on_server)

    def allocate(self, client_addr):
        relayed = f"{self.relay_id}:{next(self._port)}"
        self.alloc[relayed] = client_addr
        self.by_client[client_addr] = relayed
        self.net.register(relayed, self._on_relayed)
        return relayed

    def _maybe(self, data):
        if self.dropping:
            return None
        return self.tamper(data) if self.tamper else data

    def _on_server(self, src, dst, data):
        # data = b"SEND" + len(dst) + dst + payload
        if not data.startswith(b"SEND"):
            return
        n = data[4]
        to = data[5:5 + n].decode()
        payload = data[5 + n:]
        relayed = self.by_client.get(src)
        if relayed is None:
            return
        self.log.append((self.net.now, "out", relayed, to, payload))
        payload = self._maybe(payload)
        if payload is not None:
            self.net.send(relayed, to, payload)

    def _on_relayed(self, src, dst, data):
        client = self.alloc.get(dst)
        if client is None:
            return
        self.log.append((self.net.now, "in", src, dst, data))
        data = self._maybe(data)
        if data is None:
            return
        frm = src.encode()
        self.net.send(self.server, client, b"RLYD" + bytes([len(frm)]) + frm + bytes([len(dst)]) + dst.encode() + data)


def wrap_send(dst, payload):
    d = dst.encode()
    return b"SEND" + bytes([len(d)]) + d + payload


def unwrap_relayed(data):
    n = data[4]
    frm = data[5:5 + n].decode()
    m = data[5 + n]
    relayed = data[6 + n:6 + n + m].decode()
    return frm, relayed, data[6 + n + m:]
