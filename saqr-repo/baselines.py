"""
Baseline handshakes for a fair, protocol-level comparison with SAQR.

All baselines are SIGMA-style signed Diffie-Hellman/KEM handshakes with the
same 3-message shape, nonces, transcript MACs and HKDF as SAQR, so the only
difference is HOW the parties authenticate:

  B1  Classical:   X25519 ephemeral + ECDSA P-256 signatures  (not quantum-safe)
  B2  Classical:   X25519 ephemeral + RSA-2048 signatures     (not quantum-safe)
  B3  PQ-signed:   ML-KEM-768 ephemeral + ML-DSA-65 signatures (quantum-safe,
                   the "obvious" post-quantum design SAQR is compared against)

Credentials are assumed already cached on both sides (as in SAQR's cached mode).
Each function runs a complete handshake for BOTH parties and returns the
session key of each side so correctness can be asserted.
"""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, padding, rsa, x25519

from saqr import H, enc, kdf, mac

NL = 32


def _keys(ikm, n_a, n_b, tr):
    okm = kdf(ikm, n_a + n_b, enc(b"BASELINE", tr), 64)
    return okm[:32], okm[32:]


# ------------------------------------------------------ generic SIGMA-I
def _sigma(sign_a, verify_a, sign_b, verify_b, eph):
    """eph: object with gen_a(), resp(pub_a) -> (pub_b, ss), fin(priv_a, pub_b) -> ss"""
    # M1: A -> B
    priv_a, pub_a = eph.gen_a()
    n_a = os.urandom(NL)
    m1 = enc(pub_a, n_a)
    # M2: B -> A
    pub_b, ss_b = eph.resp(pub_a)
    n_b = os.urandom(NL)
    tr2 = H(m1, pub_b, n_b)
    k_mac_b, sk_b = _keys(ss_b, n_a, n_b, tr2)
    sig_b = sign_b(tr2)
    mac_b = mac(k_mac_b, b"B", tr2)
    # A processes M2
    ss_a = eph.fin(priv_a, pub_b)
    k_mac_a, sk_a = _keys(ss_a, n_a, n_b, tr2)
    verify_b(sig_b, tr2)
    assert mac(k_mac_a, b"B", tr2) == mac_b
    # M3: A -> B
    tr3 = H(tr2, sig_b)
    sig_a = sign_a(tr3)
    mac_a = mac(k_mac_a, b"A", tr3)
    verify_a(sig_a, tr3)
    assert mac(k_mac_b, b"A", tr3) == mac_a
    return sk_a, sk_b, (len(pub_a), len(pub_b), len(sig_b), len(sig_a))


class _X25519:
    def gen_a(self):
        k = x25519.X25519PrivateKey.generate()
        return k, k.public_key().public_bytes_raw()

    def resp(self, pub_a):
        k = x25519.X25519PrivateKey.generate()
        return k.public_key().public_bytes_raw(), k.exchange(x25519.X25519PublicKey.from_public_bytes(pub_a))

    def fin(self, priv_a, pub_b):
        return priv_a.exchange(x25519.X25519PublicKey.from_public_bytes(pub_b))


class _MLKEM:
    def gen_a(self):
        k = mlkem.MLKEM768PrivateKey.generate()
        return k, k.public_key().public_bytes_raw()

    def resp(self, pub_a):
        ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(pub_a).encapsulate()
        return ct, ss

    def fin(self, priv_a, ct):
        return priv_a.decapsulate(ct)


# long-term keys, generated once (credentials are cached)
_ec_a, _ec_b = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
_rsa_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_rsa_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_dsa_a, _dsa_b = mldsa.MLDSA65PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
_ECDSA = ec.ECDSA(hashes.SHA256())
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def b1_ecdsa():
    return _sigma(lambda m: _ec_a.sign(m, _ECDSA), lambda s, m: _ec_a.public_key().verify(s, m, _ECDSA),
                  lambda m: _ec_b.sign(m, _ECDSA), lambda s, m: _ec_b.public_key().verify(s, m, _ECDSA),
                  _X25519())


def b2_rsa():
    return _sigma(lambda m: _rsa_a.sign(m, _PSS, hashes.SHA256()),
                  lambda s, m: _rsa_a.public_key().verify(s, m, _PSS, hashes.SHA256()),
                  lambda m: _rsa_b.sign(m, _PSS, hashes.SHA256()),
                  lambda s, m: _rsa_b.public_key().verify(s, m, _PSS, hashes.SHA256()),
                  _X25519())


def b3_pq_signed():
    return _sigma(_dsa_a.sign, lambda s, m: _dsa_a.public_key().verify(s, m),
                  _dsa_b.sign, lambda s, m: _dsa_b.public_key().verify(s, m),
                  _MLKEM())


def wire_bytes(lens):
    """M1 = pub_a + N_A ; M2 = pub_b + N_B + sig_b + MAC ; M3 = sig_a + MAC (+ IDs, as in SAQR)"""
    pub_a, pub_b, sig_b, sig_a = lens
    ids = 16 + 32                      # ID_A + h_A, same as SAQR cached mode
    return (ids + pub_a + NL) + (pub_b + NL + sig_b + 32) + (sig_a + 32)


if __name__ == "__main__":
    for name, fn in [("B1 X25519+ECDSA", b1_ecdsa), ("B2 X25519+RSA-2048", b2_rsa),
                     ("B3 ML-KEM+ML-DSA", b3_pq_signed)]:
        ska, skb, lens = fn()
        assert ska == skb
        print(f"{name:22s} OK  bytes={wire_bytes(lens)}")
