import os
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pathanchor.noise_xx import pub_bytes  # noqa: E402
from pathanchor.protocol import Peer, default_policy, run_handshake  # noqa: E402
from pathanchor.sim import Network, Relay  # noqa: E402

A_HOST, B_HOST = "10.0.0.1:5000", "192.168.1.9:6000"


class Scenario:
    def __init__(self, policy_a=None, policy_b=None, signal=None, relay_tamper=None, a_extra=(),
                 pin_override=None, handshake=True):
        self.net = Network()
        self.relay = Relay(self.net, "relay1", "relay1:3478", tamper=relay_tamper)
        ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        self.ka, self.kb = ka, kb
        self.a = Peer("A", self.net, True, ka, pin_override or pub_bytes(kb), policy_a or default_policy(),
                      A_HOST, relay=self.relay, extra_candidates=a_extra)
        self.b = Peer("B", self.net, False, kb, pub_bytes(ka), policy_b or default_policy(), B_HOST)
        self.blocked = False
        self.net.filters.append(self._block_direct)
        if handshake:
            run_handshake(self.a, self.b, signal or (lambda s, m: m))
            self.a.start(); self.b.start()

    def _block_direct(self, src, dst, data):
        if self.blocked and {src, dst} == {A_HOST, B_HOST}:
            return None
        return data

    def run(self, seconds):
        self.net.run_until(self.net.now + seconds, tickers=[self.a.tick, self.b.tick])

    def events(self, peer, name):
        return [e for e in peer.log if e[1] == name]


@pytest.fixture
def scen():
    return Scenario
