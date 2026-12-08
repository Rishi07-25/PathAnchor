# Changelog

## v2 (8 Dec 2026) - protocol audit fixes
- **Noise XX m2 confidentiality:** m2 is readable by any active initiator, because the responder has not yet
  authenticated the initiator. Responder candidates moved from m2 to a new m4, sent only after m3 verifies the
  initiator's pinned key. Test T17.
- **Persistent SWITCH_ACK loss / epoch desync:** v1 abandoned an unacknowledged switch after 1.5 s while the
  responder could already have ratcheted, splitting the peers across epochs. v2 never abandons or re-issues a
  switch, commits on any authenticated record under the new epoch (implicit ACK), and the responder keeps the
  old receive key until the initiator confirms the new epoch. Unresolvable cases close the session. Tests T18, T19.
- **AEAD nonce uniqueness:** each epoch object is created once per epoch number; optional audit asserts no
  (key, nonce) pair is reused; counter limit closes the session before 2^62. Test T22.
- **Malformed frames:** relay framing accepted only from the peer's own relay; truncated or garbage frames and
  malformed authenticated payloads are counted and dropped. Test T20.
- **Asymmetric failure:** regression test T21.
- **Interference policy:** optional `on_interference = close` policy now implemented. Test T23.
- **Key lifecycle:** handshake state and superseded masters are dropped from protocol state (Python cannot
  guarantee memory zeroization).
- Controlled peer closes if its active path stays dead and no switch arrives.
