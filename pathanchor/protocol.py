"""PathAnchor proof-of-concept (v2).

Identity handshake over untrusted signaling (Noise XX + one confirmation message), candidates sent only
after the sender has authenticated the peer, mutual path validation, epoch-numbered AEAD-authenticated
path switching with key ratchet, explicit key confirmation, replay windows, downgrade defences.

Changes from v1 (see CHANGELOG.md): candidates moved out of Noise message 2 into m4; switches are never
abandoned or re-issued with different content; the responder keeps the previous receive key until the
initiator proves it has moved to the new epoch; relay-wrapped frames are accepted only from the relay;
malformed frames and payloads are counted and dropped instead of raising.
"""
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag

from .noise_xx import XXHandshake, HandshakeError
from .sim import wrap_send, unwrap_relayed

SUITE = "Noise_XX_25519_ChaChaPoly_SHA256"
DATA, PROBE, PROBE_ACK, CONSENT, CONSENT_ACK, SWITCH, SWITCH_ACK, CLOSE = range(1, 9)
TYPE_NAMES = {1: "DATA", 2: "PROBE", 3: "PROBE_ACK", 4: "CONSENT", 5: "CONSENT_ACK",
              6: "SWITCH", 7: "SWITCH_ACK", 8: "CLOSE"}
HDR = struct.Struct("!B8sIQ")          # type | cid | epoch | counter  = 21 bytes
CONSENT_INTERVAL = 1.0
STANDBY_INTERVAL = 15.0
MISSED_LIMIT = 3
GRACE = 2.0                 # receive-only lifetime of the previous epoch key after key confirmation
SWITCH_RETX = 0.5           # retransmission interval for an unacknowledged SWITCH
SWITCH_TIMEOUT = 10.0       # a switch that is neither acknowledged nor confirmed by then closes the session
CONFIRM_TIMEOUT = 10.0      # controlled peer: max time to keep the old key while waiting for confirmation
MAX_COUNTER = 2 ** 62       # close (or rekey) long before the 64-bit nonce space could wrap
WINDOW = 1024

# Optional nonce audit for tests: set to a set() to record every (key, nonce) pair sealed.
NONCE_AUDIT = None


def kdf(key: bytes, label: str, n: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=None, info=b"PA1 " + label.encode()).derive(key)


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def default_policy(**kw):
    p = {"versions": [1], "suites": [SUITE], "relay_mode": "allow", "relay_allowlist": ["relay1"],
         "recovery_backoff_max": 30, "max_downgrades": 3, "on_interference": "alert"}
    p.update(kw)
    return p


def negotiate(pa, pb):
    """Deterministic combination; raises if no common ground."""
    versions = sorted(set(pa["versions"]) & set(pb["versions"]))
    suites = [s for s in pa["suites"] if s in pb["suites"]]
    if not versions or not suites:
        raise HandshakeError("no common version/suite")
    return {
        "version": versions[-1],
        "suite": suites[0],
        "relay_mode": "never" if "never" in (pa["relay_mode"], pb["relay_mode"]) else "allow",
        "relay_allowlist": sorted(set(pa["relay_allowlist"]) & set(pb["relay_allowlist"])),
        "recovery_backoff_max": min(pa["recovery_backoff_max"], pb["recovery_backoff_max"]),
        "max_downgrades": min(pa["max_downgrades"], pb["max_downgrades"]),
        "on_interference": "close" if "close" in (pa["on_interference"], pb["on_interference"]) else "alert",
    }


class ReplayWindow:
    def __init__(self, size=WINDOW):
        self.size, self.top, self.bits = size, -1, 0

    def check(self, ctr):
        if ctr > self.top:
            return True
        if self.top - ctr >= self.size:
            return False
        return not (self.bits >> (self.top - ctr)) & 1

    def update(self, ctr):
        if ctr > self.top:
            shift = ctr - self.top
            self.bits = ((self.bits << shift) | 1) & ((1 << self.size) - 1)
            self.top = ctr
        else:
            self.bits |= 1 << (self.top - ctr)


class Epoch:
    def __init__(self, number, master, initiator):
        self.number, self.master = number, master
        i2r, r2i = kdf(master, "i2r"), kdf(master, "r2i")
        self.send_key, self.recv_key = (i2r, r2i) if initiator else (r2i, i2r)
        self.send_ctr = 0
        self.window = ReplayWindow()
        self.expires = None        # receive-only deadline once superseded and confirmed


class Path:
    def __init__(self, pid, local, remote, kind, prio):
        self.pid, self.local, self.remote, self.kind, self.prio = pid, local, remote, kind, prio
        self.my_cid = self.peer_cid = None
        self.validated = False         # my own probe was answered from the expected address
        self.peer_probed = False       # I received a valid probe from the peer on this path
        self.challenge = None
        self.next_probe = 0.0
        self.backoff = 1.0
        self.consent_nonce = None
        self.last_consent = -1e9
        self.missed = 0
        self.last_rx = -1e9

    def __repr__(self):
        return f"<Path {self.kind} {self.local}->{self.remote['addr']} v={self.validated}>"


class Peer:
    def __init__(self, name, net, initiator, static_priv, pinned_peer_pub, policy, host_addr,
                 relay=None, extra_candidates=()):
        self.name, self.net, self.initiator = name, net, initiator
        self.controlling = initiator
        self.s, self.pinned, self.policy = static_priv, pinned_peer_pub, policy
        self.host = host_addr
        self.cands = [{"type": "host", "addr": host_addr, "prio": 100}]
        self.relay = relay
        self.relayed_addr = None
        if relay is not None:
            self.relayed_addr = relay.allocate(host_addr)
            self.cands.append({"type": "relay", "addr": self.relayed_addr, "relay_id": relay.relay_id, "prio": 10})
        self.cands.extend(extra_candidates)
        net.register(host_addr, self._on_packet)
        self.log, self.inbox, self.counters, self.alerts = [], [], {}, []
        self.state = "INIT"
        self.paths, self.by_cid = {}, {}
        self.active = None
        self.epoch = self.pending = self.prev = None
        self.pending_switch = None
        self.last_switch_hash = None
        self.active_dead_since = None
        self.awaiting_confirm_since = None   # controlled peer: ratcheted, waiting for initiator's first e+1 record
        self.downgrades = []
        self.peer_cands = None
        self.hs = None

    # ------------------------------------------------------------------ utils
    def _ev(self, what, **detail):
        self.log.append((round(self.net.now, 3), what, detail))

    def _count(self, key):
        self.counters[key] = self.counters.get(key, 0) + 1

    # -------------------------------------------------------- Phase 1: handshake
    # m1 A->B: offer_A (clear, bound in prologue), e
    # m2 B->A: e, ee, s, es, {policy_B}            -- no addresses: B has not authenticated A yet
    # m3 A->B: s, se, {candidates_A, H(negotiated)} -- A has authenticated B (pinned key) before sending
    # m4 B->A: AEAD_{k_m4}(candidates_B)            -- sent only after B has authenticated A
    def hs_m1(self):
        self.offer = {"versions": self.policy["versions"], "suites": self.policy["suites"], "policy": self.policy}
        self.hs = XXHandshake(True, self.s, b"PathAnchor/1" + canon(self.offer))
        return {"offer": self.offer, "noise": self.hs.write_m1()}

    def hs_m2(self, m1):
        self.peer_offer = m1["offer"]
        self.hs = XXHandshake(False, self.s, b"PathAnchor/1" + canon(m1["offer"]))
        self.hs.read_m1(m1["noise"])
        self.negotiated = negotiate(self.peer_offer["policy"], self.policy)
        return {"noise": self.hs.write_m2(canon({"policy": self.policy}))}

    def hs_m3(self, m2):
        payload = json.loads(self.hs.read_m2(m2["noise"]))
        if self.hs.rs != self.pinned:
            raise HandshakeError("responder static key does not match pinned identity (MITM?)")
        self.negotiated = negotiate(self.policy, payload["policy"])
        out = canon({"cands": self.cands, "neg": hashlib.sha256(canon(self.negotiated)).hexdigest()})
        return {"noise": self.hs.write_m3(out)}

    def hs_m4(self, m3):
        payload = json.loads(self.hs.read_m3(m3["noise"]))
        if self.hs.rs != self.pinned:
            raise HandshakeError("initiator static key does not match pinned identity (MITM?)")
        if payload["neg"] != hashlib.sha256(canon(self.negotiated)).hexdigest():
            raise HandshakeError("negotiated policy mismatch (downgrade attempt)")
        self.peer_cands = payload["cands"]
        ct = ChaCha20Poly1305(self._m4_key()).encrypt(b"\x00" * 12, canon({"cands": self.cands}),
                                                       b"PA1 m4" + self.hs.handshake_hash)
        m4 = {"ct": ct}
        self._established()
        return m4

    def hs_finish(self, m4):
        try:
            pt = ChaCha20Poly1305(self._m4_key()).decrypt(b"\x00" * 12, m4["ct"],
                                                         b"PA1 m4" + self.hs.handshake_hash)
        except InvalidTag as exc:
            raise HandshakeError("m4 authentication failed") from exc
        self.peer_cands = json.loads(pt)["cands"]
        self._established()

    def _m4_key(self):
        return kdf(self.hs.chaining_key, "m4")

    def _established(self):
        master0 = kdf(self.hs.chaining_key, "master")
        self.epoch = Epoch(0, master0, self.initiator)
        self._build_paths(master0)
        self.hs = None                     # drop handshake state (chaining key) from protocol state
        self.state = "CONNECTING"
        self._ev("handshake_ok", negotiated=self.negotiated, paths=len(self.paths))

    def _usable_cand(self, c):
        if c.get("type") != "relay":
            return True
        return (self.negotiated["relay_mode"] == "allow" and c.get("relay_id") in self.negotiated["relay_allowlist"])

    def _build_paths(self, master0):
        mine = [c for c in self.cands if self._usable_cand(c)]
        theirs = [c for c in self.peer_cands if self._usable_cand(c)]
        for lc in mine:
            for rc in theirs:
                if lc["type"] == "relay" and rc["type"] == "relay":
                    continue
                ic, rcand = (lc, rc) if self.initiator else (rc, lc)
                pid = hashlib.sha256(canon(ic) + canon(rcand)).hexdigest()[:16]
                kind = "relay" if "relay" in (lc["type"], rc["type"]) else "direct"
                p = Path(pid, lc, rc, kind, min(lc["prio"], rc["prio"]))
                me, them = ("I", "R") if self.initiator else ("R", "I")
                p.my_cid = kdf(master0, "cid" + pid + me, 8)
                p.peer_cid = kdf(master0, "cid" + pid + them, 8)
                self.paths[pid] = p
                self.by_cid[p.my_cid] = p

    # ---------------------------------------------------------- record layer
    def _raw_send(self, path, data):
        if path.local["type"] == "relay":
            self.net.send(self.host, self.relay.server, wrap_send(path.remote["addr"], data))
        else:
            self.net.send(self.host, path.remote["addr"], data)

    def _seal(self, path, rtype, obj, epoch=None):
        ep = epoch or self.epoch
        if ep.send_ctr >= MAX_COUNTER:
            self._close("counter exhausted")
            return None
        pt = obj if isinstance(obj, bytes) else canon(obj)
        hdr = HDR.pack(rtype, path.peer_cid, ep.number, ep.send_ctr)
        nonce = b"\x00" * 4 + ep.send_ctr.to_bytes(8, "big")
        if NONCE_AUDIT is not None:
            key = (ep.send_key, nonce)
            assert key not in NONCE_AUDIT, "AEAD nonce reuse"
            NONCE_AUDIT.add(key)
        ep.send_ctr += 1
        return hdr + ChaCha20Poly1305(ep.send_key).encrypt(nonce, pt, hdr)

    def send_record(self, path, rtype, obj, epoch=None):
        if self.state == "CLOSED":
            return None
        rec = self._seal(path, rtype, obj, epoch)
        if rec is not None:
            self._raw_send(path, rec)
        return rec

    def _recv_epoch(self, n):
        for ep in (self.epoch, self.pending, self.prev):
            if ep is not None and ep.number == n:
                if ep is self.prev and ep.expires is not None and self.net.now > ep.expires:
                    return None
                return ep
        return None

    def _on_packet(self, src, dst, data):
        if self.state in ("INIT", "CLOSED"):
            return
        if data.startswith(b"RLYD"):
            if self.relay is None or src != self.relay.server:
                self._count("malformed"); return          # relay framing accepted only from our relay
            try:
                src, _relayed, data = unwrap_relayed(data)
            except (IndexError, UnicodeDecodeError):
                self._count("malformed"); return
        if len(data) < HDR.size + 16:
            self._count("malformed"); return
        rtype, cid, en, ctr = HDR.unpack(data[:HDR.size])
        path = self.by_cid.get(cid)
        if path is None:
            self._count("unknown_cid"); return
        ep = self._recv_epoch(en)
        if ep is None:
            self._count("stale_epoch"); self._ev("drop_stale_epoch", type=TYPE_NAMES.get(rtype), epoch=en); return
        if not ep.window.check(ctr):
            self._count("replay"); self._ev("drop_replay", type=TYPE_NAMES.get(rtype), ctr=ctr); return
        try:
            pt = ChaCha20Poly1305(ep.recv_key).decrypt(b"\x00" * 4 + ctr.to_bytes(8, "big"), data[HDR.size:],
                                                       data[:HDR.size])
        except InvalidTag:
            self._count("auth_fail"); self._ev("drop_auth_fail", path=path.kind); return
        ep.window.update(ctr)
        # Key confirmation: the controlled peer erases the old key only once the initiator uses the new one.
        if ep is self.epoch and self.awaiting_confirm_since is not None and not self.controlling:
            self.awaiting_confirm_since = None
            if self.prev is not None:
                self.prev.expires = self.net.now + GRACE
            self._ev("key_confirmed", epoch=ep.number)
        # Implicit acknowledgement: any authenticated record under the pending epoch commits the switch.
        if ep is self.pending and self.pending_switch is not None and rtype != SWITCH_ACK:
            self._commit_switch(implicit=True)
        addr_ok = (src == path.remote["addr"])
        if not addr_ok:
            # Authentic but from an unexpected address (NAT rebinding or a raced copy from elsewhere).
            # Accept application data, but never move or answer to that address without validation.
            self._count("addr_mismatch"); self._ev("addr_mismatch", src=src, expected=path.remote["addr"])
        else:
            path.last_rx = self.net.now
        try:
            self._dispatch(path, rtype, pt, ep, addr_ok)
        except (ValueError, KeyError, TypeError, AttributeError):
            self._count("malformed_payload")

    def _dispatch(self, path, rtype, pt, ep, addr_ok):
        if rtype == DATA:
            self.inbox.append(pt); return
        msg = json.loads(pt)
        if not isinstance(msg, dict):
            raise ValueError("payload is not an object")
        if rtype == PROBE:
            if not addr_ok:
                return                                         # anti-amplification / anti-redirect
            path.peer_probed = True
            self.send_record(path, PROBE_ACK, {"pid": path.pid, "c": str(msg["c"])})
            if not path.validated and (path.challenge is None or self.net.now >= path.next_probe):
                self._probe(path)                              # triggered check
        elif rtype == PROBE_ACK:
            if addr_ok and path.challenge and msg["c"] == path.challenge:
                path.validated, path.challenge, path.missed = True, None, 0
                path.backoff = 1.0
                self._ev("path_validated", kind=path.kind)
        elif rtype == CONSENT:
            if addr_ok:
                self.send_record(path, CONSENT_ACK, {"n": str(msg["n"])})
        elif rtype == CONSENT_ACK:
            if addr_ok and msg["n"] == path.consent_nonce:
                path.consent_nonce, path.missed = None, 0
        elif rtype == SWITCH:
            self._on_switch(path, msg, pt, ep)
        elif rtype == SWITCH_ACK:
            self._on_switch_ack(path, msg)
        elif rtype == CLOSE:
            self._close("peer_closed")
        else:
            self._count("unknown_type")

    # ------------------------------------------------------ path validation
    def _probe(self, path):
        path.challenge = os.urandom(16).hex()
        path.next_probe = self.net.now + path.backoff
        self.send_record(path, PROBE, {"pid": path.pid, "c": path.challenge})

    def start(self):
        for p in sorted(self.paths.values(), key=lambda p: -p.prio):
            self._probe(p)

    # ---------------------------------------------------------- switching
    def _best_path(self, exclude=None):
        cands = [p for p in self.paths.values() if p.validated and p.peer_probed and p is not exclude
                 and p.missed < MISSED_LIMIT]
        return max(cands, key=lambda p: p.prio) if cands else None

    def initiate_switch(self, to, reason, evidence=None):
        assert self.controlling and self.pending_switch is None
        new_n = self.epoch.number + 1
        msg = {"new_epoch": new_n, "from": self.active.pid if self.active else None, "to": to.pid,
               "reason": reason, "evidence": evidence or {}}
        pt = canon(msg)
        # The pending epoch is created exactly once per epoch number and never re-created, so no
        # (key, nonce) pair can repeat even if this switch is retransmitted many times.
        self.pending = Epoch(new_n, kdf(self.epoch.master, "ratchet"), self.initiator)
        self.pending_switch = {"pt": pt, "to": to, "from": self.active, "sent": self.net.now,
                               "first": self.net.now, "msg": msg}
        self.send_record(to, SWITCH, pt)
        if self.active is not None and self.active is not to:
            self.send_record(self.active, SWITCH, pt)          # also on old path in case it is half-alive
        self._ev("switch_sent", reason=reason, to=to.kind, epoch=new_n)

    def _ratchet(self, new_epoch, expires):
        old = self.epoch
        old.master = None                                       # only the newest master is kept
        old.expires = expires
        self.prev, self.epoch, self.pending = old, new_epoch, None

    def _on_switch(self, path, msg, pt, ep):
        h = hashlib.sha256(pt).hexdigest()
        if self.controlling:
            self._count("switch_rejected"); self._ev("switch_rejected", why="sender is not controlling"); return
        if msg["new_epoch"] == self.epoch.number and h == self.last_switch_hash:
            to = self.paths.get(msg["to"])                       # lost ACK: idempotent re-ACK
            if to:
                self.send_record(to, SWITCH_ACK, {"epoch": self.epoch.number, "h": h})
            return
        if msg["new_epoch"] != self.epoch.number + 1 or ep is not self.epoch:
            self._count("switch_rejected"); self._ev("switch_rejected", why="epoch", got=msg["new_epoch"]); return
        if self.awaiting_confirm_since is not None:
            self._count("switch_rejected"); self._ev("switch_rejected", why="previous switch unconfirmed"); return
        to = self.paths.get(msg["to"])
        if to is None or not to.validated:
            self._count("switch_rejected"); self._ev("switch_rejected", why="target not validated"); return
        if to.kind == "relay":
            rid = (to.local if to.local["type"] == "relay" else to.remote).get("relay_id")
            if self.negotiated["relay_mode"] != "allow" or rid not in self.negotiated["relay_allowlist"]:
                self._count("switch_rejected"); self._ev("switch_rejected", why="relay not allowed"); return
        frm = self.paths.get(msg["from"]) if msg["from"] else None
        if msg["reason"] == "PATH_FAILED":
            if msg["evidence"].get("missed", 0) < MISSED_LIMIT:
                self._count("switch_rejected"); self._ev("switch_rejected", why="insufficient evidence"); return
            if frm is not None and self.net.now - frm.last_rx < 1.5:
                self.alerts.append(("asymmetric_interference", self.net.now))
                self._ev("alert", kind="asymmetric_interference")
        # Keep the old receive key (no expiry) until the initiator confirms the new epoch.
        self._ratchet(Epoch(msg["new_epoch"], kdf(self.epoch.master, "ratchet"), self.initiator), expires=None)
        self.awaiting_confirm_since = self.net.now
        self.last_switch_hash = h
        self.active = to
        self.state = "RELAYED" if to.kind == "relay" else "DIRECT"
        self.send_record(to, SWITCH_ACK, {"epoch": self.epoch.number, "h": h})
        self._ev("switch_accepted", reason=msg["reason"], to=to.kind, epoch=self.epoch.number)

    def _on_switch_ack(self, path, msg):
        ps = self.pending_switch
        if not ps or msg["epoch"] != self.pending.number or msg["h"] != hashlib.sha256(ps["pt"]).hexdigest():
            self._count("bad_switch_ack"); return
        self._commit_switch(implicit=False)

    def _commit_switch(self, implicit):
        ps = self.pending_switch
        frm = ps["from"]
        self._ratchet(self.pending, expires=self.net.now + GRACE)
        self.active, self.pending_switch = ps["to"], None
        self.state = "RELAYED" if self.active.kind == "relay" else "DIRECT"
        self._ev("switch_committed", to=self.active.kind, epoch=self.epoch.number, implicit=implicit,
                 latency_ms=round((self.net.now - ps["first"]) * 1000, 1))
        # Confirm the new epoch to the controlled peer right away.
        self.send_record(self.active, CONSENT, {"n": os.urandom(8).hex()})
        if frm is not None and frm.kind == "direct" and self.active.kind == "relay":
            self.downgrades = [t for t in self.downgrades if self.net.now - t < 600] + [self.net.now]
            if len(self.downgrades) > self.negotiated["max_downgrades"]:
                self.alerts.append(("interference_suspected", self.net.now))
                self._ev("alert", kind="interference_suspected", downgrades=len(self.downgrades))
                if self.negotiated["on_interference"] == "close":
                    self.send_record(self.active, CLOSE, {"why": "interference"})
                    self._close("interference policy")

    # ------------------------------------------------------------- app + tick
    def send_app(self, data: bytes):
        if self.active is None or self.state == "CLOSED":
            return False
        self.send_record(self.active, DATA, data)
        return True

    def _close(self, why):
        if self.state != "CLOSED":
            self.state = "CLOSED"
            self._ev("closed", why=why)
            self.epoch = self.prev = self.pending = None       # drop all keys from protocol state

    def tick(self, now):
        if self.state in ("INIT", "CLOSED"):
            return
        if self.prev is not None and self.prev.expires is not None and now > self.prev.expires:
            self.prev = None                                   # drop superseded keys
        if self.awaiting_confirm_since is not None and now - self.awaiting_confirm_since > CONFIRM_TIMEOUT:
            self._close("new epoch never confirmed (fail closed)")
            return
        # liveness / consent
        for p in self.paths.values():
            interval = CONSENT_INTERVAL if p is self.active else STANDBY_INTERVAL
            if (p is self.active or p.validated) and now - p.last_consent >= interval:
                if p.consent_nonce is not None:
                    p.missed += 1
                p.consent_nonce = os.urandom(8).hex()
                p.last_consent = now
                self.send_record(p, CONSENT, {"n": p.consent_nonce})
                if p.missed >= MISSED_LIMIT and p.validated:
                    p.validated = p.peer_probed = False
                    p.challenge = None
                    p.next_probe = now + p.backoff
                    self._ev("path_failed", kind=p.kind, missed=p.missed)
            if self.state == "CLOSED":
                return
        if not self.controlling:
            # The controlled peer cannot switch on its own; if its active path stays dead and no switch
            # arrives, it closes instead of waiting forever.
            if self.active is not None and self.active.missed >= MISSED_LIMIT:
                if self.active_dead_since is None:
                    self.active_dead_since = now
                elif now - self.active_dead_since > SWITCH_TIMEOUT + 5:
                    self._close("active path dead and no switch received (fail closed)")
            else:
                self.active_dead_since = None
            return
        # An unacknowledged switch is retransmitted unchanged; it is never abandoned or re-issued.
        ps = self.pending_switch
        if ps:
            if now - ps["first"] > SWITCH_TIMEOUT:
                self._close("switch never acknowledged (fail closed)")
            elif now - ps["sent"] >= SWITCH_RETX:
                ps["sent"] = now
                self.send_record(ps["to"], SWITCH, ps["pt"])
                if ps["from"] is not None and ps["from"] is not ps["to"]:
                    self.send_record(ps["from"], SWITCH, ps["pt"])
            return
        # initial activation / failover
        if self.active is None or self.active.missed >= MISSED_LIMIT:
            best = self._best_path(exclude=self.active)
            if best is None:
                if self.active is not None:
                    self._close("no usable path (fail closed)")
                return
            if self.active is None:
                self.initiate_switch(best, "INITIAL")
            else:
                self.initiate_switch(best, "PATH_FAILED",
                                     {"missed": self.active.missed,
                                      "last_ok_ms": int((now - self.active.last_rx) * 1000)})
            return
        # recovery: while relayed, re-probe direct with backoff and upgrade when validated both ways
        if self.active.kind == "relay":
            for p in self.paths.values():
                if p.kind != "direct":
                    continue
                if p.validated and p.peer_probed:
                    self.initiate_switch(p, "UPGRADE")
                    return
                if now >= p.next_probe:
                    p.backoff = min(p.backoff * 2, self.negotiated["recovery_backoff_max"]) if p.challenge else p.backoff
                    self._probe(p)


def run_handshake(a, b, signal=lambda stage, msg: msg):
    """Carry the four handshake messages through an (untrusted) signaling function."""
    m1 = signal("m1", a.hs_m1())
    m2 = signal("m2", b.hs_m2(m1))
    m3 = signal("m3", a.hs_m3(m2))
    m4 = signal("m4", b.hs_m4(m3))
    a.hs_finish(m4)
