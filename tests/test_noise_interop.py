"""Our Noise XX implementation must interoperate with the reference `noiseprotocol` library."""
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from noise.connection import NoiseConnection, Keypair

from pathanchor.noise_xx import XXHandshake, priv_bytes, pub_bytes


def _ref(initiator, key, prologue):
    n = NoiseConnection.from_name(b"Noise_XX_25519_ChaChaPoly_SHA256")
    n.set_as_initiator() if initiator else n.set_as_responder()
    n.set_keypair_from_private_bytes(Keypair.STATIC, priv_bytes(key))
    n.set_prologue(prologue)
    n.start_handshake()
    return n


def test_ours_initiator_vs_reference_responder():
    ka, kb, pro = X25519PrivateKey.generate(), X25519PrivateKey.generate(), b"PathAnchor/1{}"
    me, ref = XXHandshake(True, ka, pro), _ref(False, kb, pro)
    assert ref.read_message(me.write_m1(b"")) == b""
    assert me.read_m2(ref.write_message(b"m2-payload")) == b"m2-payload"
    assert ref.read_message(me.write_m3(b"m3-payload")) == b"m3-payload"
    assert ref.handshake_finished and me.rs == pub_bytes(kb)
    k1, _ = me.split()
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    ct = ChaCha20Poly1305(k1).encrypt(b"\x00" * 12, b"transport", b"")
    assert ref.decrypt(ct) == b"transport"


def test_reference_initiator_vs_ours_responder():
    ka, kb, pro = X25519PrivateKey.generate(), X25519PrivateKey.generate(), b"p"
    ref, me = _ref(True, ka, pro), XXHandshake(False, kb, pro)
    me.read_m1(ref.write_message(b""))
    assert ref.read_message(me.write_m2(b"hello")) == b"hello"
    assert me.read_m3(ref.write_message(b"world")) == b"world"
    assert me.rs == pub_bytes(ka)
