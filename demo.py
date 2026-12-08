"""End-to-end demo + measurements for the report.
Scenario: connect direct -> attacker blocks direct (forced relay) -> blocking stops -> recovery to direct.
Latencies (one-way): direct A<->B 25 ms; A<->relay 15 ms; relay<->B 30 ms."""
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "tests"))
from conftest import Scenario, A_HOST, B_HOST  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402
from pathanchor.noise_xx import XXHandshake  # noqa: E402
from pathanchor.protocol import HDR  # noqa: E402


def latency(src, dst):
    pair = {src.split(":")[0], dst.split(":")[0]}
    if pair == {A_HOST.split(":")[0], B_HOST.split(":")[0]}:
        return 0.025
    if "relay1" in pair and A_HOST.split(":")[0] in pair:
        return 0.015
    return 0.030


def scenario_run():
    s = Scenario(handshake=False)
    s.net.latency = latency
    from pathanchor.protocol import run_handshake
    run_handshake(s.a, s.b); s.a.start(); s.b.start()
    s.run(1.0)
    t_block = s.net.now
    s.blocked = True
    # keep sending app data every 100 ms to measure the outage
    delivered = []
    for i in range(80):
        s.a.send_app(b"seq%03d" % i)
        s.run(0.1)
    got = [m for m in s.b.inbox if m.startswith(b"seq")]
    lost = 80 - len(got)
    t_unblock = s.net.now
    s.blocked = False
    s.run(40.0)
    return s, t_block, t_unblock, lost


def env():
    import platform, cryptography
    try:
        import noise
        nv = getattr(noise, "__version__", "0.3.1")
    except ImportError:
        nv = "n/a"
    cpu = platform.processor() or "unknown"
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip(); break
    except OSError:
        pass
    print("== Environment ==")
    print(f"  Python {platform.python_version()} on {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"  CPU: {cpu}; cores visible: {os.cpu_count()}")
    print(f"  cryptography {cryptography.__version__}, noiseprotocol {nv}")


def main():
    env()
    s, t_block, t_unblock, lost = scenario_run()
    print("== Event trace (initiator A) ==")
    for t, ev, d in s.a.log:
        if ev in ("handshake_ok", "path_validated", "switch_sent", "switch_committed", "path_failed", "alert",
                  "key_confirmed"):
            d2 = {k: v for k, v in d.items() if k != "negotiated"}
            print(f"  t={t:7.3f}s  {ev:17s} {d2}")
    print("== Event trace (responder B) ==")
    for t, ev, d in s.b.log:
        if ev in ("switch_accepted", "path_failed", "alert", "key_confirmed"):
            print(f"  t={t:7.3f}s  {ev:17s} {d}")
    commits = [e for e in s.a.log if e[1] == "switch_committed"]
    failover = [e for e in commits if e[2]["to"] == "relay"][0]
    recovery = [e for e in commits if e[0] > t_unblock][0]
    print("== Metrics ==")
    print(f"  switch commit latency (one RTT on target path): {[e[2]['latency_ms'] for e in commits]} ms")
    print(f"  failover: blocked at {t_block:.2f}s, relay committed at {failover[0]:.3f}s "
          f"-> outage {failover[0]-t_block:.2f}s; app messages lost during outage: {lost}/80")
    print(f"  recovery: unblocked at {t_unblock:.2f}s, back to direct at {recovery[0]:.3f}s "
          f"-> {recovery[0]-t_unblock:.2f}s (backoff-limited)")
    print(f"  final epoch A={s.a.epoch.number} B={s.b.epoch.number}, states {s.a.state}/{s.b.state}")
    print(f"  relay saw {len(s.relay.log)} datagrams; plaintext visible: "
          f"{any(b'seq0' in e[4] for e in s.relay.log)}")

    # CPU costs (real wall-clock on this machine)
    N = 300
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    t0 = time.perf_counter()
    for _ in range(N):
        i, r = XXHandshake(True, ka, b"p"), XXHandshake(False, kb, b"p")
        r.read_m1(i.write_m1()); i.read_m2(r.write_m2(b"x" * 200)); r.read_m3(i.write_m3(b"y" * 200))
    hs_ms = (time.perf_counter() - t0) / N * 1000
    key = os.urandom(32); aead = ChaCha20Poly1305(key); pt = os.urandom(1200)
    M = 20000
    t0 = time.perf_counter()
    for c in range(M):
        hdr = HDR.pack(1, b"\x00" * 8, 1, c)
        aead.encrypt(b"\x00" * 4 + c.to_bytes(8, "big"), pt, hdr)
    dt = time.perf_counter() - t0
    print(f"  Noise XX handshake core, both sides, mean of {N} runs (CPU): {hs_ms:.2f} ms")
    print(f"  record seal 1200 B: {dt/M*1e6:.1f} us/record, {M*1200*8/dt/1e6:.0f} Mbit/s single core (Python)")
    print(f"  per-record overhead: {HDR.size} B header + 16 B tag = {HDR.size+16} B")


if __name__ == "__main__":
    main()
