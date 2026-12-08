"""PathAnchor PoC test suite: functional scenarios (T1, T5, T9) and attacks (T2-T4, T6-T8, T10-T16)."""
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from pathanchor.noise_xx import HandshakeError, XXHandshake, pub_bytes
from pathanchor.protocol import HDR, SWITCH, DATA, PROBE, default_policy, run_handshake, canon
from conftest import Scenario, A_HOST, B_HOST

SECRET = b"TOP-SECRET-PAYLOAD-0xC0FFEE"


def connect(s, t=1.0):
    s.run(t)
    assert s.a.state == "DIRECT" and s.b.state == "DIRECT"


# ---------------------------------------------------------------- functional
def test_T1_handshake_and_direct_path():
    s = Scenario()
    connect(s)
    assert s.a.epoch.number == 1 and s.b.epoch.number == 1
    assert s.a.active.kind == "direct"
    s.a.send_app(b"hello"); s.b.send_app(b"hi back"); s.run(0.2)
    assert s.b.inbox == [b"hello"] and s.a.inbox == [b"hi back"]
    # both relay and direct paths validated (relay kept as warm standby)
    assert all(p.validated for p in s.a.paths.values())


def test_T5_failover_to_relay_keeps_session_and_relay_sees_only_ciphertext():
    s = Scenario()
    connect(s)
    s.blocked = True
    s.run(6.0)
    assert s.a.state == "RELAYED" and s.b.state == "RELAYED"
    assert s.a.epoch.number == 2 == s.b.epoch.number
    s.a.send_app(SECRET); s.run(0.3)
    assert s.b.inbox[-1] == SECRET
    assert s.relay.log, "relay must have forwarded traffic"
    assert all(SECRET not in entry[4] for entry in s.relay.log)
    sw = s.events(s.a, "switch_sent")[-1][2]
    assert sw["reason"] == "PATH_FAILED"


def test_T9_recovery_back_to_direct_after_blocking_stops():
    s = Scenario()
    connect(s)
    s.blocked = True; s.run(6.0)
    assert s.a.state == "RELAYED"
    s.blocked = False; s.run(35.0)
    assert s.a.state == "DIRECT" and s.b.state == "DIRECT"
    assert s.a.epoch.number == 3
    assert s.events(s.a, "switch_sent")[-1][2]["reason"] == "UPGRADE"


# ------------------------------------------------------- signaling attacks
def test_T2_signaling_strips_relay_policy_downgrade_detected():
    """A requires relay_mode=never; S rewrites offer_A to 'allow' and drops a suite."""
    def evil(stage, msg):
        if stage == "m1":
            msg = copy.deepcopy(msg)
            msg["offer"]["policy"]["relay_mode"] = "allow"
        return msg
    with pytest.raises(HandshakeError):
        Scenario(policy_a=default_policy(relay_mode="never"), signal=evil)


def test_T3_signaling_tampers_encrypted_candidates():
    def evil(stage, msg):
        if stage == "m2":
            n = bytearray(msg["noise"]); n[-20] ^= 0x01
            return {"noise": bytes(n)}
        return msg
    with pytest.raises(HandshakeError):
        Scenario(signal=evil)


def test_T4_signaling_mitm_key_substitution_detected():
    """S terminates Noise with A using its own static key and relays to B."""
    mitm_key = X25519PrivateKey.generate()

    def evil(stage, msg):
        if stage == "m2":
            # S answers m1 itself (it saw it in clear) with its own static key
            hs = XXHandshake(False, mitm_key, b"PathAnchor/1" + canon(evil.m1["offer"]))
            hs.read_m1(evil.m1["noise"])
            return {"noise": hs.write_m2(canon({"policy": default_policy(), "cands": [], "ts": 0}))}
        if stage == "m1":
            evil.m1 = msg
        return msg
    with pytest.raises(HandshakeError, match="pinned"):
        Scenario(signal=evil)


# ------------------------------------------------------------ path attacks
def test_T6_forged_switch_rejected():
    s = Scenario(); connect(s)
    p = s.b.active
    forged = HDR.pack(SWITCH, p.my_cid, s.b.epoch.number, 10_000) + b"\x00" * 64
    s.net.inject(A_HOST, B_HOST, forged); s.run(0.2)
    assert s.b.counters.get("auth_fail", 0) >= 1
    assert s.b.epoch.number == 1 and s.b.active is p


def test_T7_replayed_old_switch_rejected():
    s = Scenario()
    captured = []
    s.net.filters.append(lambda src, dst, d: (captured.append((src, dst, d)) or d)
                         if len(d) > 21 and d[0] == SWITCH else d)
    connect(s)
    old = captured[0]
    # (a) immediate replay: caught by the replay window
    s.net.inject(*old); s.run(0.1)
    assert s.b.counters.get("replay", 0) >= 1 and s.b.epoch.number == 1
    # (b) replay after later switches: key for that epoch is erased
    s.blocked = True; s.run(6.0); s.blocked = False; s.run(35.0)
    assert s.b.epoch.number == 3
    s.net.inject(*old); s.run(0.1)
    assert s.b.counters.get("stale_epoch", 0) >= 1 and s.b.epoch.number == 3 and s.b.state == "DIRECT"


def test_T8_replayed_data_rejected():
    s = Scenario(); connect(s)
    cap = []
    s.net.filters.append(lambda src, dst, d: (cap.append((src, dst, d)) or d) if d[0] == DATA else d)
    s.a.send_app(b"pay 100"); s.run(0.1)
    for _ in range(5):
        s.net.inject(*cap[0])
    s.run(0.2)
    assert s.b.inbox.count(b"pay 100") == 1 and s.b.counters["replay"] == 5


def test_T10_unlisted_attacker_relay_never_used():
    evil_cand = {"type": "relay", "addr": "evilrelay:9999", "relay_id": "evil", "prio": 50}
    s = Scenario(a_extra=[evil_cand]); connect(s)
    assert all(p.remote.get("relay_id") != "evil" and p.local.get("relay_id") != "evil"
               for p in s.a.paths.values() for _ in [0])
    s.blocked = True; s.run(6.0)
    assert s.a.active.local.get("relay_id") == "relay1"
    assert s.net.sent_to.get("evilrelay:9999", 0) == 0


def test_T11_relay_tampering_detected_and_dropped():
    flips = {"n": 0}

    def tamper(d):
        if len(d) > 40 and d[0] == DATA and flips["n"] < 3:
            flips["n"] += 1
            d = bytearray(d); d[-1] ^= 0xFF; return bytes(d)
        return d
    s = Scenario(relay_tamper=tamper); connect(s)
    s.blocked = True; s.run(6.0)
    for i in range(5):
        s.a.send_app(b"msg%d" % i)
    s.run(0.5)
    assert s.b.counters.get("auth_fail", 0) == 3
    assert s.b.inbox == [b"msg3", b"msg4"]


def test_T12_spoofed_source_does_not_hijack_path():
    s = Scenario(); connect(s)
    attacker = "6.6.6.6:666"
    cap = []

    def race(src, dst, d):
        if d[0] == DATA and src == A_HOST and not cap:
            cap.append(d)
            s.net.inject(attacker, B_HOST, d)          # attacker races a copy from its own address
            return None                                # and suppresses the original
        return d
    s.net.filters.append(race)
    s.a.send_app(b"x"); s.run(0.1)
    s.net.filters.remove(race)
    before = s.net.sent_to.get(attacker, 0)
    s.b.send_app(b"reply"); s.run(3.0)
    assert s.b.counters.get("addr_mismatch", 0) == 1
    assert s.b.active.remote["addr"] == A_HOST
    assert s.net.sent_to.get(attacker, 0) == before == 0


def test_T13_relay_never_policy_fails_closed():
    s = Scenario(policy_b=default_policy(relay_mode="never")); connect(s)
    assert s.a.negotiated["relay_mode"] == "never"
    assert all(p.kind == "direct" for p in s.a.paths.values())
    s.blocked = True; s.run(8.0)
    assert s.a.state == "CLOSED"
    assert s.relay.log == []


def test_T14_flapping_triggers_interference_alert():
    s = Scenario(); connect(s)
    for _ in range(5):
        s.blocked = True; s.run(6.0)
        s.blocked = False; s.run(35.0)
    assert any(a[0] == "interference_suspected" for a in s.a.alerts)


def test_T15_no_amplification_towards_spoofed_victim():
    s = Scenario(); connect(s)
    victim = "203.0.113.7:80"
    cap = []
    s.net.filters.append(lambda src, dst, d: (cap.append(d) or d) if d[0] == PROBE else d)
    p = [x for x in s.a.paths.values() if x.kind == "direct"][0]
    s.a._probe(p); s.run(0.1)
    for _ in range(50):
        s.net.inject(victim, B_HOST, cap[-1])                       # replayed valid probe, spoofed src
        s.net.inject(victim, B_HOST, HDR.pack(PROBE, s.b.active.my_cid, 1, 99999) + b"\x00" * 60)
    s.run(0.5)
    assert s.net.sent_to.get(victim, 0) == 0
    # legit probe/ack sizes: ack never exceeds 3x the probe
    acks = [t for t in s.net.trace if t[1] == B_HOST and t[4][0] == 3]
    probes = [t for t in s.net.trace if t[2] == B_HOST and t[4][0] == PROBE]
    assert max(a[3] for a in acks) <= 3 * min(p[3] for p in probes)


def test_T16_connection_ids_unlinkable_across_paths():
    s = Scenario(); connect(s)
    cids = set()
    for p in s.a.paths.values():
        cids.update([p.my_cid, p.peer_cid])
    assert len(cids) == 2 * len(s.a.paths)


def test_lost_switch_ack_is_retransmitted_idempotently():
    s = Scenario(); connect(s)
    dropped = {"n": 0}

    def drop_ack(src, dst, d):
        if d.startswith(b"RLYD") or len(d) < 21:
            return d
        if d[0] == 7 and dropped["n"] < 1:
            dropped["n"] += 1; return None
        return d
    s.net.filters.append(drop_ack)
    s.blocked = True; s.run(8.0)
    assert s.a.state == "RELAYED" and s.a.epoch.number == s.b.epoch.number == 2


def test_T10b_relay_blackholes_everything_is_dos_only():
    s = Scenario(); connect(s)
    s.blocked = True; s.run(6.0)
    assert s.a.state == "RELAYED"
    s.relay.dropping = True
    s.a.send_app(SECRET); s.run(8.0)
    assert s.a.state == "CLOSED"                       # fail closed, nothing sent elsewhere
    assert SECRET not in s.b.inbox
    assert all(SECRET not in e[4] for e in s.relay.log)


# ------------------------------------------------------------ v2 regression tests
import os
import random

import pathanchor.protocol as proto
from pathanchor.noise_xx import XXHandshake as _XX
from pathanchor.protocol import SWITCH_ACK, CONSENT


def test_T17_m2_reveals_no_addresses_to_unauthenticated_initiator():
    """Noise XX m2 is readable by whoever sent m1. An attacker initiating to B must learn no candidates."""
    s = Scenario(handshake=False)
    evil_key = X25519PrivateKey.generate()
    offer = {"versions": [1], "suites": [proto.SUITE], "policy": default_policy()}
    hs = _XX(True, evil_key, b"PathAnchor/1" + canon(offer))
    m2 = s.b.hs_m2({"offer": offer, "noise": hs.write_m1()})
    payload = hs.read_m2(m2["noise"])                         # attacker can decrypt m2
    assert B_HOST.encode() not in payload and b"cands" not in payload
    m3 = {"noise": hs.write_m3(canon({"cands": [], "neg": "x"}))}
    with pytest.raises(HandshakeError, match="pinned"):
        s.b.hs_m4(m3)                                          # B refuses before sending its candidates


def test_T18_persistent_switch_ack_loss_commits_implicitly_without_desync():
    s = Scenario(); connect(s)
    s.net.filters.append(lambda src, dst, d: None if (not d.startswith(b"RLYD") and len(d) > 21
                                                       and d[0] == SWITCH_ACK) else d)
    s.blocked = True; s.run(8.0)
    assert s.a.state == "RELAYED" and s.b.state == "RELAYED"
    assert s.a.epoch.number == s.b.epoch.number == 2
    assert any(e[2].get("implicit") for e in s.events(s.a, "switch_committed"))
    assert s.events(s.b, "key_confirmed")
    s.a.send_app(b"after"); s.run(0.5)
    assert s.b.inbox[-1] == b"after"


def test_T19_lost_switch_is_never_reissued_and_fails_closed():
    s = Scenario(); connect(s)
    s.net.filters.append(lambda src, dst, d: None if (not d.startswith(b"SEND") and not d.startswith(b"RLYD")
                                                       and len(d) > 21 and d[0] == SWITCH) else d)
    s.blocked = True; s.run(20.0)
    sent_e2 = [e for e in s.events(s.a, "switch_sent") if e[2]["epoch"] == 2]
    assert len(sent_e2) == 1                                   # one switch, retransmitted unchanged
    assert s.a.state == "CLOSED" and s.b.state == "CLOSED"     # both fail closed; no split epochs in use
    assert any("switch never acknowledged" in e[2]["why"] for e in s.events(s.a, "closed"))


def test_T20_malformed_frames_are_dropped_without_crashing():
    s = Scenario(); connect(s)
    rng = random.Random(7)
    for _ in range(300):
        n = rng.randrange(0, 80)
        junk = bytes(rng.randrange(256) for _ in range(n))
        s.net.inject("6.6.6.6:1", A_HOST, junk)
        s.net.inject("6.6.6.6:1", A_HOST, b"RLYD" + junk)               # relay framing from a non-relay
        s.net.inject("relay1:3478", A_HOST, b"RLYD" + junk[:3])         # truncated framing, spoofed relay src
    # an authenticated but malformed payload (buggy or hostile peer)
    s.a.send_record(s.a.active, SWITCH, b"not json")
    s.a.send_record(s.a.active, 99, {"x": 1})
    s.run(1.0)
    assert s.a.state == "DIRECT" and s.b.state == "DIRECT"
    assert s.a.counters.get("malformed", 0) > 0
    assert s.b.counters.get("malformed_payload", 0) >= 1 and s.b.counters.get("unknown_type", 0) >= 1


def test_T21_asymmetric_failure_fails_over_and_is_flagged():
    s = Scenario(); connect(s)
    s.net.filters.append(lambda src, dst, d: None if (src == B_HOST and dst == A_HOST) else d)
    s.run(6.0)
    assert s.a.state == "RELAYED" and s.b.state == "RELAYED"
    assert any(a[0] == "asymmetric_interference" for a in s.b.alerts)


def test_T22_no_aead_nonce_reuse_across_switches_losses_and_flapping():
    proto.NONCE_AUDIT = set()
    try:
        s = Scenario(); connect(s)
        drop = {"n": 0}

        def lossy(src, dst, d):
            if not d.startswith(b"RLYD") and len(d) > 21 and d[0] == SWITCH_ACK and drop["n"] < 3:
                drop["n"] += 1; return None
            return d
        s.net.filters.append(lossy)
        for _ in range(4):
            s.blocked = True; s.run(6.0)
            for i in range(5):
                s.a.send_app(b"m%d" % i); s.b.send_app(b"r%d" % i)
            s.blocked = False; s.run(35.0)
        assert len(proto.NONCE_AUDIT) > 100                     # audit really ran
    finally:
        proto.NONCE_AUDIT = None


def test_T23_interference_close_policy_fails_closed():
    s = Scenario(policy_b=default_policy(on_interference="close")); connect(s)
    for _ in range(5):
        s.blocked = True; s.run(6.0)
        s.blocked = False; s.run(35.0)
        if s.a.state == "CLOSED":
            break
    assert s.a.state == "CLOSED"
    assert any(e[2]["why"] == "interference policy" for e in s.events(s.a, "closed"))
