"""
SAQR demo: one honest run, then eight attacks that must all be rejected.
Run:  python demo.py
"""
import copy
import time

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from saqr import (Agent, Credential, H, SAQRError, TrustAnchor, canonical, card_hash,
                  handshake, verify_chain)

ta = TrustAnchor()
card = {"description": "demo agent", "skills": ["search", "summarize"], "url": "https://x.example"}
A = Agent("agent-A", card, ta)
B = Agent("agent-B", card, ta)
C = Agent("agent-C", card, ta)
for x, y in [(A, B), (B, A), (B, C), (C, B)]:
    x.discover(y.card, y.cred)

results = []


def expect_reject(name, fn):
    try:
        fn()
        results.append((name, "ACCEPTED  <-- PROBLEM"))
    except SAQRError as e:
        results.append((name, f"rejected: {e}"))


# ---- honest run
sa, sb = handshake(A, B)
assert sa.sk_enc == sb.sk_enc and sa.sk_auth == sb.sk_auth
msg = sa.send_task(b"Summarize Q3 sales report", scope=["read:reports"])
body, tok = sb.recv_task(msg)
print("Honest run: handshake OK, shared key equal, task delivered:", body.decode())


# ---- 1. Agent Card spoofing: attacker publishes B's card + copied credential, own keys
def card_spoof():
    mallory = Agent("agent-B", card, TrustAnchor())       # its own fake TA
    A.discover(mallory.card, mallory.cred)                 # fails: not signed by the real TA
expect_reject("1. Forged card / fake TA credential", card_spoof)


# ---- 2. Impersonation with B's REAL credential copied (no sk_B)
def impersonate_b():
    mallory = Agent("mallory", card, ta)
    m1, st = A.initiate("agent-B")
    # Mallory intercepts M1 and answers as B using her own KEM key: cannot open ct_B
    mallory.trusted["agent-A"] = A.cred
    m1_redirect = dict(m1)
    m2, _ = mallory.respond(m1_redirect)                   # her ss_B is wrong
    A.finish(m2, st)                                       # MAC_B check fails
expect_reject("2. Impersonate B with copied credential", impersonate_b)


# ---- 3. Replay of M1
def replay_m1():
    m1, _ = A.initiate("agent-B")
    B.respond(m1)
    B.respond(m1)
expect_reject("3. Replay M1", replay_m1)


# ---- 4. Stale M1 (old timestamp)
def stale_m1():
    m1, _ = A.initiate("agent-B")
    m1["ts_a"] -= 120
    B.respond(m1)
expect_reject("4. Stale M1 (timestamp)", stale_m1)


# ---- 5. MitM changes B's X25519 share in M2
def mitm_m2():
    m1, st = A.initiate("agent-B")
    m2, _ = B.respond(m1)
    m2 = dict(m2, x_b=bytes(32 * [9]))
    A.finish(m2, st)
expect_reject("5. MitM tampers with M2", mitm_m2)


# ---- 6. Task body swap (ciphertext tampering)
def task_swap():
    s_a, s_b = handshake(A, B)
    m = s_a.send_task(b"read report", ["read:reports"])
    ct = bytearray(m["ct"]); ct[10] ^= 1
    s_b.recv_task({"ctr": m["ctr"], "ct": bytes(ct)})
expect_reject("6. Task content tampered", task_swap)


# ---- 7. Task replay
def task_replay():
    s_a, s_b = handshake(A, B)
    m = s_a.send_task(b"pay invoice 42", ["pay"])
    s_b.recv_task(m)
    s_b.recv_task(m)
expect_reject("7. Task replay", task_replay)


# ---- 8. Scope escalation in A -> B -> C chain
def escalate():
    now = int(time.time())
    tok_ab = {"tid": "t1", "h_from": A.cred.card_hash.hex(), "h_to": B.cred.card_hash.hex(),
              "scope": ["read:reports", "redelegate"], "exp": now + 300}
    d_a = A.sign_delegation(tok_ab)
    tok_bc = {"tid": "t2", "h_from": B.cred.card_hash.hex(), "h_to": C.cred.card_hash.hex(),
              "scope": ["read:reports", "pay"], "exp": now + 200, "parent": H(d_a).hex()}
    d_b = B.sign_delegation(tok_bc)
    verify_chain([(tok_ab, d_a, A.cred), (tok_bc, d_b, B.cred)], ta.vk, C.cred)
expect_reject("8. Scope escalation in delegation chain", escalate)


# ---- 9. Impersonate A towards B (copied Cred_A, no sk_A): cannot open ct_A, so guesses MAC_A
def impersonate_a():
    import os
    m1, _ = A.initiate("agent-B")          # attacker replays A's public values
    m2, st_b = B.respond(m1)
    B.confirm({"mac_a": os.urandom(32)}, st_b)
expect_reject("9. Impersonate A with copied credential", impersonate_a)


# ---- valid chain must pass
now = int(time.time())
tok_ab = {"tid": "t1", "h_from": A.cred.card_hash.hex(), "h_to": B.cred.card_hash.hex(),
          "scope": ["read:reports", "redelegate"], "exp": now + 300}
d_a = A.sign_delegation(tok_ab)
tok_bc = {"tid": "t2", "h_from": B.cred.card_hash.hex(), "h_to": C.cred.card_hash.hex(),
          "scope": ["read:reports"], "exp": now + 200, "parent": H(d_a).hex()}
d_b = B.sign_delegation(tok_bc)
verify_chain([(tok_ab, d_a, A.cred), (tok_bc, d_b, B.cred)], ta.vk, C.cred)
print("Valid A -> B -> C delegation chain: accepted\n")

print("Attacks:")
for name, r in results:
    print(f"  {name:45s} {r}")
assert all(r.startswith("rejected") for _, r in results), "an attack was accepted!"
print("\nAll attacks rejected.")
