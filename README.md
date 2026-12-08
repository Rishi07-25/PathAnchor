# PathAnchor proof-of-concept (v2)

Authenticated, downgrade-resistant path switching for P2P sessions across NAT and untrusted relays
(Protocol Zero Surprise Research Round, Problem 3, Team ACE).

This is a **simulation-based** proof-of-concept: real cryptography (X25519, ChaCha20-Poly1305, HKDF-SHA256,
Noise XX), but a discrete-event network simulator instead of real sockets, NATs and TURN servers.

## Run

```
pip install cryptography noiseprotocol pytest
python -m pytest -v tests      # 27 tests: interop, functional, attack scenarios, protocol-robustness regressions
python demo.py                 # environment, event trace and measurements used in Section 6.4 of the report
```

Tested with Python 3.13, cryptography 50.0.1, noiseprotocol 0.3.1, pytest 9.1.1 (Linux x86_64).
Simulation results are deterministic; CPU timings vary by machine.

## Layout

- `pathanchor/noise_xx.py` - Noise_XX_25519_ChaChaPoly_SHA256 from the spec (checked against `noiseprotocol`)
- `pathanchor/protocol.py` - 4-message handshake (Noise XX + m4), policy negotiation, path validation, epoch key
  schedule, AEAD record layer, replay windows, SWITCH/SWITCH_ACK with retransmission, implicit commit and key
  confirmation, recovery, interference detector, fail-closed modes, optional AEAD nonce audit
- `pathanchor/sim.py` - discrete-event network, attacker filters/injection, logging TURN-like relay
- `tests/` - pytest suite (T1-T23 map to Sections 5.5 and 6.4 of the report)
- `demo.py` - block direct path -> relay failover -> recovery, with timing and CPU measurements

See `CHANGELOG.md` for what changed after the internal protocol audit.
