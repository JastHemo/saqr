"""
Protocol-level comparison: SAQR vs three baseline handshakes (see baselines.py).
Same machine, same harness, both parties, credentials cached.
Run:  python compare.py      -> compare_results.csv
"""
import csv
import statistics as st
import time

from baselines import b1_ecdsa, b2_rsa, b3_pq_signed, wire_bytes
from saqr import Agent, TrustAnchor, handshake

N = 300

ta = TrustAnchor()
A, B = Agent("agent-A", {"d": "a"}, ta), Agent("agent-B", {"d": "b"}, ta)
A.discover(B.card, B.cred)
B.discover(A.card, A.cred)
SAQR_BYTES = 4696          # cached mode, from FIPS 203/204 sizes (see bench.py)


def timeit(fn, n=N):
    for _ in range(20):
        fn()
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return st.mean(ts), st.stdev(ts)


rows = []
for name, fn, pq, sigs in [
    ("X25519 + ECDSA P-256", b1_ecdsa, False, 2),
    ("X25519 + RSA-2048", b2_rsa, False, 2),
    ("ML-KEM-768 + ML-DSA-65 (signed PQ)", b3_pq_signed, True, 2),
]:
    _, _, lens = fn()
    m, s = timeit(fn)
    rows.append((name, m, s, wire_bytes(lens), pq, sigs))

m, s = timeit(lambda: handshake(A, B, False))
rows.append(("SAQR (KEM-authenticated, hybrid)", m, s, SAQR_BYTES, True, 0))

with open("compare_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["protocol", "mean_ms", "stdev_ms", "bytes", "quantum_safe", "signatures_per_handshake"])
    for r in rows:
        w.writerow([r[0], f"{r[1]:.4f}", f"{r[2]:.4f}", r[3], r[4], r[5]])

print(f"{'Protocol':38s} {'ms':>8s} {'sd':>7s} {'bytes':>7s}  PQ  sigs")
for r in rows:
    print(f"{r[0]:38s} {r[1]:8.3f} {r[2]:7.3f} {r[3]:7d}  {'yes' if r[4] else 'no ':3s} {r[5]}")
pq_signed, saqr = rows[2], rows[3]
print(f"\nSAQR vs signed PQ: {pq_signed[1] / saqr[1]:.1f}x faster, "
      f"{100 * (1 - saqr[3] / pq_signed[3]):.0f}% fewer bytes")
