"""
SAQR micro-benchmarks: primitive costs, full handshake time, message sizes.
Run:  python bench.py          (writes results.csv and prints a table)
"""
import csv
import os
import platform
import statistics
import time

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519

from saqr import Agent, H, TrustAnchor, handshake, kdf, mac

N = 1000            # iterations per primitive
N_HS = 200          # full handshakes


def bench(name, fn, n=N):
    for _ in range(20):
        fn()
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return name, statistics.mean(ts), statistics.stdev(ts)


kem = mlkem.MLKEM768PrivateKey.generate()
kem_pk = kem.public_key()
_, ct = kem_pk.encapsulate()
dsa = mldsa.MLDSA65PrivateKey.generate()
sig = dsa.sign(b"m" * 64)
xa = x25519.X25519PrivateKey.generate()
xb_pub = x25519.X25519PrivateKey.generate().public_key()
k = os.urandom(32)

rows = [
    bench("ML-KEM-768 KeyGen", mlkem.MLKEM768PrivateKey.generate),
    bench("ML-KEM-768 Encaps", kem_pk.encapsulate),
    bench("ML-KEM-768 Decaps", lambda: kem.decapsulate(ct)),
    bench("ML-DSA-65 Sign", lambda: dsa.sign(b"m" * 64)),
    bench("ML-DSA-65 Verify", lambda: dsa.public_key().verify(sig, b"m" * 64)),
    bench("X25519 KeyGen+DH", lambda: x25519.X25519PrivateKey.generate().exchange(xb_pub)),
    bench("SHA3-256 hash", lambda: H(b"x" * 256)),
    bench("HMAC-SHA3-256", lambda: mac(k, b"x" * 256)),
    bench("HKDF-SHA3-256 (64 B)", lambda: kdf(k * 4, k, b"info", 64)),
]

# classical baselines (what OAuth/JWT-style A2A auth uses today)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_sig = rsa_k.sign(b"m" * 64, padding.PKCS1v15(), hashes.SHA256())
ec_k = ec.generate_private_key(ec.SECP256R1())
ec_sig = ec_k.sign(b"m" * 64, ec.ECDSA(hashes.SHA256()))
rows += [
    bench("[baseline] RSA-2048 Sign", lambda: rsa_k.sign(b"m" * 64, padding.PKCS1v15(), hashes.SHA256())),
    bench("[baseline] RSA-2048 Verify", lambda: rsa_k.public_key().verify(rsa_sig, b"m" * 64, padding.PKCS1v15(), hashes.SHA256())),
    bench("[baseline] ECDSA P-256 Sign", lambda: ec_k.sign(b"m" * 64, ec.ECDSA(hashes.SHA256()))),
    bench("[baseline] ECDSA P-256 Verify", lambda: ec_k.public_key().verify(ec_sig, b"m" * 64, ec.ECDSA(hashes.SHA256()))),
]

ta = TrustAnchor()
card = {"description": "bench agent"}
A, B = Agent("agent-A", card, ta), Agent("agent-B", card, ta)
A.discover(B.card, B.cred)
B.discover(A.card, A.cred)
rows.append(bench("Full handshake, cached creds (A+B)", lambda: handshake(A, B, False), N_HS))
rows.append(bench("Full handshake, first contact (A+B)", lambda: handshake(A, B, True), N_HS))

# message sizes in bytes (payload fields only, no transport framing)
PK, CT, SS, X, NN, TS, MACL, ID, HL = 1184, 1088, 32, 32, 32, 8, 32, 16, 32
CRED = ID + HL + PK + 1952 + 8 + 3309
sizes = {
    "M1 (first contact, full Cred_A)": CRED + PK + X + CT + NN + TS,
    "M1 (cached, ID_A + h_A)": ID + HL + PK + X + CT + NN + TS,
    "M2": CT + CT + X + NN + MACL,
    "M3": MACL,
}
sizes["Handshake total (cached)"] = sizes["M1 (cached, ID_A + h_A)"] + sizes["M2"] + sizes["M3"]
sizes["Handshake total (first contact)"] = sizes["M1 (first contact, full Cred_A)"] + sizes["M2"] + sizes["M3"]

env = f"{platform.processor() or platform.machine()} | Python {platform.python_version()}"
with open("results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["operation", "mean_ms", "stdev_ms", "environment"])
    for name, m, s in rows:
        w.writerow([name, f"{m:.4f}", f"{s:.4f}", env])
    for name, b in sizes.items():
        w.writerow([f"size: {name}", b, "", env])

print(f"Environment: {env}\n")
print(f"{'Operation':40s} {'mean (ms)':>10s} {'stdev':>8s}")
for name, m, s in rows:
    print(f"{name:40s} {m:10.4f} {s:8.4f}")
print(f"\n{'Message':40s} {'bytes':>10s}")
for name, b in sizes.items():
    print(f"{name:40s} {b:10d}")
