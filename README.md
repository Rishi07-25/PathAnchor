# PathAnchor proof-of-concept

Authenticated, downgrade-resistant path switching for P2P sessions across NAT and untrusted relays
(Protocol Zero Surprise Research Round, Problem 3, Team ACE).

## Run

```
pip install cryptography noiseprotocol pytest
python -m pytest -v tests      # 20 tests: interop, functional, 14 attack scenarios, robustness
python demo.py                 # event trace + measurements used in Section 6.4 of the report
```

## Layout

- `pathanchor/noise_xx.py` - Noise_XX_25519_ChaChaPoly_SHA256 from the spec (checked against `noiseprotocol`)
- `pathanchor/protocol.py` - policy negotiation, encrypted candidates, path validation, epoch key schedule,
  AEAD record layer, replay windows, SWITCH/SWITCH_ACK, recovery, interference detector, fail-closed mode
- `pathanchor/sim.py` - discrete-event network, attacker filters/injection, logging TURN-like relay
- `tests/` - pytest suite (T1-T16 map to the attack table in Section 5.5 of the report)
- `demo.py` - block direct path -> relay failover -> recovery, with timing and CPU measurements
