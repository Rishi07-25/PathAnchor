"""Minimal Noise_XX_25519_ChaChaPoly_SHA256 (Noise spec rev 34), written for the PathAnchor PoC.

Interoperability with the reference `noiseprotocol` library is checked in tests/test_noise_interop.py.
Only what PathAnchor needs: XX pattern, prologue, payloads, and access to the final chaining key.
"""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidTag

PROTOCOL_NAME = b"Noise_XX_25519_ChaChaPoly_SHA256"
HASHLEN = 32
DHLEN = 32


class HandshakeError(Exception):
    pass


def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def noise_hkdf(ck: bytes, ikm: bytes, n: int):
    temp = _hmac(ck, ikm)
    o1 = _hmac(temp, b"\x01")
    o2 = _hmac(temp, o1 + b"\x02")
    if n == 2:
        return o1, o2
    o3 = _hmac(temp, o2 + b"\x03")
    return o1, o2, o3


def pub_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def priv_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())


def dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


class CipherState:
    def __init__(self):
        self.k = None
        self.n = 0

    def init_key(self, k):
        self.k, self.n = k, 0

    def _nonce(self):
        return b"\x00" * 4 + self.n.to_bytes(8, "little")

    def encrypt_with_ad(self, ad, pt):
        if self.k is None:
            return pt
        ct = ChaCha20Poly1305(self.k).encrypt(self._nonce(), pt, ad)
        self.n += 1
        return ct

    def decrypt_with_ad(self, ad, ct):
        if self.k is None:
            return ct
        try:
            pt = ChaCha20Poly1305(self.k).decrypt(self._nonce(), ct, ad)
        except InvalidTag as exc:
            raise HandshakeError("handshake AEAD failure (transcript mismatch or tampering)") from exc
        self.n += 1
        return pt


class SymmetricState:
    def __init__(self):
        name = PROTOCOL_NAME
        self.h = name.ljust(HASHLEN, b"\x00") if len(name) <= HASHLEN else _hash(name)
        self.ck = self.h
        self.cs = CipherState()

    def mix_key(self, ikm):
        self.ck, temp_k = noise_hkdf(self.ck, ikm, 2)
        self.cs.init_key(temp_k)

    def mix_hash(self, data):
        self.h = _hash(self.h + data)

    def encrypt_and_hash(self, pt):
        ct = self.cs.encrypt_with_ad(self.h, pt)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ct):
        pt = self.cs.decrypt_with_ad(self.h, ct)
        self.mix_hash(ct)
        return pt


class XXHandshake:
    """XX:  -> e   <- e, ee, s, es   -> s, se"""

    def __init__(self, initiator: bool, static_priv: X25519PrivateKey, prologue: bytes):
        self.initiator = initiator
        self.s = static_priv
        self.e = None
        self.re = None
        self.rs = None
        self.ss = SymmetricState()
        self.ss.mix_hash(prologue)
        self.step = 0

    # --- initiator ---
    def write_m1(self, payload=b""):
        assert self.initiator and self.step == 0
        self.e = X25519PrivateKey.generate()
        e_pub = pub_bytes(self.e)
        self.ss.mix_hash(e_pub)
        out = e_pub + self.ss.encrypt_and_hash(payload)
        self.step = 1
        return out

    def read_m2(self, msg):
        msg = bytes(msg)
        assert self.initiator and self.step == 1
        if len(msg) < DHLEN + DHLEN + 16 + 16:
            raise HandshakeError("m2 too short")
        self.re = msg[:DHLEN]
        self.ss.mix_hash(self.re)
        self.ss.mix_key(dh(self.e, self.re))                      # ee
        enc_s = msg[DHLEN:DHLEN + DHLEN + 16]
        self.rs = self.ss.decrypt_and_hash(enc_s)                  # s
        self.ss.mix_key(dh(self.e, self.rs))                       # es
        payload = self.ss.decrypt_and_hash(msg[DHLEN + DHLEN + 16:])
        self.step = 2
        return payload

    def write_m3(self, payload=b""):
        assert self.initiator and self.step == 2
        out = self.ss.encrypt_and_hash(pub_bytes(self.s))          # s
        self.ss.mix_key(dh(self.s, self.re))                       # se
        out += self.ss.encrypt_and_hash(payload)
        self.step = 3
        return out

    # --- responder ---
    def read_m1(self, msg):
        msg = bytes(msg)
        assert not self.initiator and self.step == 0
        if len(msg) < DHLEN:
            raise HandshakeError("m1 too short")
        self.re = msg[:DHLEN]
        self.ss.mix_hash(self.re)
        payload = self.ss.decrypt_and_hash(msg[DHLEN:])
        self.step = 1
        return payload

    def write_m2(self, payload=b""):
        assert not self.initiator and self.step == 1
        self.e = X25519PrivateKey.generate()
        e_pub = pub_bytes(self.e)
        self.ss.mix_hash(e_pub)
        self.ss.mix_key(dh(self.e, self.re))                       # ee
        out = e_pub + self.ss.encrypt_and_hash(pub_bytes(self.s))  # s
        self.ss.mix_key(dh(self.s, self.re))                       # es
        out += self.ss.encrypt_and_hash(payload)
        self.step = 2
        return out

    def read_m3(self, msg):
        msg = bytes(msg)
        assert not self.initiator and self.step == 2
        if len(msg) < DHLEN + 16 + 16:
            raise HandshakeError("m3 too short")
        self.rs = self.ss.decrypt_and_hash(msg[:DHLEN + 16])       # s
        self.ss.mix_key(dh(self.e, self.rs))                       # se
        payload = self.ss.decrypt_and_hash(msg[DHLEN + 16:])
        self.step = 3
        return payload

    def split(self):
        """Standard Noise Split() for interop checks."""
        return noise_hkdf(self.ss.ck, b"", 2)

    @property
    def chaining_key(self):
        return self.ss.ck

    @property
    def handshake_hash(self):
        return self.ss.h
