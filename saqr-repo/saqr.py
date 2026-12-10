"""
SAQR v0.1 - reference prototype.

A Lightweight Post-Quantum Mutual Authentication and Key Agreement Scheme
for Secure AI Agent-to-Agent Communication.

Primitives (NIST FIPS 203 / 204, via the `cryptography` package >= 46):
  ML-KEM-768   static + ephemeral KEM (authentication and key agreement)
  ML-DSA-65    Trust Anchor credentials and multi-hop delegation only
  X25519       hybrid ephemeral share
  SHA3-256, HMAC-SHA3-256, HKDF-SHA3-256, AES-256-GCM

This is research code for the thesis prototype, not production code.
The full specification is in the SAQR paper.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTO = b"SAQR-v1"
DELTA_T = 30          # seconds, freshness window for TS_A
NONCE_LEN = 32        # 256-bit nonces


class SAQRError(Exception):
    """Raised whenever a check in the protocol fails."""


# ---------------------------------------------------------------- helpers

def enc(*parts: bytes) -> bytes:
    """Unambiguous concatenation: every part is length-prefixed (the || in the spec)."""
    out = bytearray()
    for p in parts:
        out += struct.pack(">I", len(p)) + p
    return bytes(out)


def H(*parts: bytes) -> bytes:
    return hashlib.sha3_256(enc(*parts)).digest()


def mac(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, enc(*parts), hashlib.sha3_256).digest()


def kdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA3_256(), length=length, salt=salt, info=info).derive(ikm)


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def card_hash(card: dict) -> bytes:
    """h_X = H(Card_X), computed on the card WITHOUT its credential extension."""
    clean = {k: v for k, v in card.items() if k != "saqr_credential"}
    return H(canonical(clean))


def x25519_pub(sk: x25519.X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes_raw()


# ------------------------------------------------- Phase 1: registration

@dataclass
class Credential:
    agent_id: str
    card_hash: bytes
    kem_pk: bytes      # ML-KEM-768 encapsulation key (1184 B)
    sig_vk: bytes      # ML-DSA-65 verification key (1952 B)
    exp: int
    sigma: bytes = b""  # ML-DSA-65 signature by the TA (3309 B)

    def signed_part(self) -> bytes:
        return enc(self.agent_id.encode(), self.card_hash, self.kem_pk,
                   self.sig_vk, struct.pack(">Q", self.exp))

    def to_bytes(self) -> bytes:
        return enc(self.signed_part(), self.sigma)


class TrustAnchor:
    def __init__(self):
        self._gk = mldsa.MLDSA65PrivateKey.generate()
        self.vk = self._gk.public_key().public_bytes_raw()

    def register(self, agent_id: str, card: dict, kem_pk: bytes, sig_vk: bytes,
                 ttl: int = 86400) -> Credential:
        # In a deployment the TA first checks that the agent controls the
        # domain serving its Agent Card (out of scope for the prototype).
        cred = Credential(agent_id, card_hash(card), kem_pk, sig_vk, int(time.time()) + ttl)
        cred.sigma = self._gk.sign(cred.signed_part())
        return cred


def verify_credential(cred: Credential, vk_ta: bytes, card: dict | None = None) -> None:
    """Phase 2 checks: TA signature, card fingerprint, expiry."""
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(vk_ta).verify(cred.sigma, cred.signed_part())
    except InvalidSignature:
        raise SAQRError("credential signature invalid (not issued by the TA)")
    if card is not None and card_hash(card) != cred.card_hash:
        raise SAQRError("Agent Card does not match the fingerprint in its credential")
    if time.time() >= cred.exp:
        raise SAQRError("credential expired")


# --------------------------------------------------------- session object

@dataclass
class Session:
    me: str
    peer: str
    h_me: bytes
    h_peer: bytes
    sk_enc: bytes
    sk_auth: bytes
    send_ctr: int = 0
    recv_ctr: int = 0

    def _aad(self, sender: str, receiver: str) -> bytes:
        return enc(sender.encode(), receiver.encode())

    @staticmethod
    def _nonce(sender: str, receiver: str, ctr: int) -> bytes:
        # Both directions share SK_enc, so the direction goes into the nonce:
        # A->B and B->A never reuse an AES-GCM nonce.
        return struct.pack(">IQ", 0 if sender < receiver else 1, ctr)

    # Phase 4, single hop: A -> B
    def send_task(self, body: bytes, scope: list[str], ttl: int = 300,
                  tid: str | None = None) -> dict:
        self.send_ctr += 1
        tok = {
            "tid": tid or os.urandom(8).hex(),
            "h_body": H(body).hex(),
            "h_from": self.h_me.hex(),
            "h_to": self.h_peer.hex(),
            "scope": sorted(scope),
            "exp": int(time.time()) + ttl,
            "ctr": self.send_ctr,
        }
        tok_b = canonical(tok)
        tau = mac(self.sk_auth, tok_b)
        nonce = self._nonce(self.me, self.peer, self.send_ctr)
        ct = AESGCM(self.sk_enc).encrypt(nonce, enc(body, tok_b, tau),
                                         self._aad(self.me, self.peer))
        return {"ctr": self.send_ctr, "ct": ct}

    def recv_task(self, msg: dict) -> tuple[bytes, dict]:
        nonce = self._nonce(self.peer, self.me, msg["ctr"])
        try:
            pt = AESGCM(self.sk_enc).decrypt(nonce, msg["ct"], self._aad(self.peer, self.me))
        except InvalidTag:
            raise SAQRError("task rejected: AEAD check failed (tampered or wrong session)")
        body, tok_b, tau = _split(pt, 3)
        if not hmac.compare_digest(tau, mac(self.sk_auth, tok_b)):
            raise SAQRError("task rejected: token MAC invalid")
        tok = json.loads(tok_b)
        if tok["ctr"] != msg["ctr"] or tok["ctr"] <= self.recv_ctr:
            raise SAQRError("task rejected: replayed or out-of-order counter")
        if bytes.fromhex(tok["h_body"]) != H(body):
            raise SAQRError("task rejected: body does not match token (task swap)")
        if bytes.fromhex(tok["h_to"]) != self.h_me or bytes.fromhex(tok["h_from"]) != self.h_peer:
            raise SAQRError("task rejected: token addressed to a different agent")
        if time.time() >= tok["exp"]:
            raise SAQRError("task rejected: token expired")
        self.recv_ctr = tok["ctr"]
        return body, tok


def _split(data: bytes, n: int) -> list[bytes]:
    parts, i = [], 0
    for _ in range(n):
        (ln,) = struct.unpack(">I", data[i:i + 4])
        parts.append(data[i + 4:i + 4 + ln])
        i += 4 + ln
    if i != len(data):
        raise SAQRError("malformed message")
    return parts


# ------------------------------------------------------------------ agent

@dataclass
class _InitState:
    peer: str
    esk: mlkem.MLKEM768PrivateKey
    xa: x25519.X25519PrivateKey
    ss_b: bytes
    m1: dict


@dataclass
class _RespState:
    peer: str
    tr: bytes
    k_mac: bytes
    sk: bytes


class Agent:
    def __init__(self, agent_id: str, card: dict, ta: TrustAnchor):
        self.id = agent_id
        self.card = dict(card, name=agent_id)
        self._kem_sk = mlkem.MLKEM768PrivateKey.generate()
        self._sig_gk = mldsa.MLDSA65PrivateKey.generate()
        self.vk_ta = ta.vk
        self.cred = ta.register(agent_id, self.card,
                                self._kem_sk.public_key().public_bytes_raw(),
                                self._sig_gk.public_key().public_bytes_raw())
        self.card["saqr_credential"] = "attached"   # published alongside the card
        self.trusted: dict[str, Credential] = {}     # discovery cache
        self.seen_nonces: set[bytes] = set()          # replay cache for N_A

    # Phase 2: discovery
    def discover(self, card: dict, cred: Credential) -> None:
        verify_credential(cred, self.vk_ta, card)
        if card.get("name") != cred.agent_id:
            raise SAQRError("card name does not match credential identity")
        self.trusted[cred.agent_id] = cred

    def _peer(self, agent_id: str) -> Credential:
        if agent_id not in self.trusted:
            raise SAQRError(f"unknown agent {agent_id}: run discovery first")
        return self.trusted[agent_id]

    # Phase 3, M1: A -> B
    def initiate(self, peer_id: str, send_full_cred: bool = True) -> tuple[dict, _InitState]:
        peer = self._peer(peer_id)
        esk = mlkem.MLKEM768PrivateKey.generate()
        xa = x25519.X25519PrivateKey.generate()
        ss_b, ct_b = mlkem.MLKEM768PublicKey.from_public_bytes(peer.kem_pk).encapsulate()
        m1 = {
            "id_a": self.id,
            "cred_a": self.cred if send_full_cred else None,
            "h_a": self.cred.card_hash,
            "epk": esk.public_key().public_bytes_raw(),
            "x_a": x25519_pub(xa),
            "ct_b": ct_b,
            "n_a": os.urandom(NONCE_LEN),
            "ts_a": int(time.time()),
        }
        return m1, _InitState(peer_id, esk, xa, ss_b, m1)

    @staticmethod
    def _m1_bytes(m1: dict) -> bytes:
        cred = m1["cred_a"].to_bytes() if m1["cred_a"] else b""
        return enc(m1["id_a"].encode(), cred, m1["h_a"], m1["epk"], m1["x_a"],
                   m1["ct_b"], m1["n_a"], struct.pack(">Q", m1["ts_a"]))

    @staticmethod
    def _derive(ss_e, ss_x, ss_a, ss_b, n_a, n_b, id_a, id_b, h_a, h_b, tr):
        okm = kdf(ss_e + ss_x + ss_a + ss_b, n_a + n_b,
                  enc(PROTO, id_a.encode(), id_b.encode(), h_a, h_b, tr), 64)
        return okm[:32], okm[32:]          # K_mac, SK

    # Phase 3, M2: B -> A
    def respond(self, m1: dict) -> tuple[dict, _RespState]:
        if abs(time.time() - m1["ts_a"]) > DELTA_T:
            raise SAQRError("M1 rejected: timestamp outside the freshness window")
        if m1["n_a"] in self.seen_nonces:
            raise SAQRError("M1 rejected: nonce already used (replay)")
        if m1["cred_a"] is not None:
            verify_credential(m1["cred_a"], self.vk_ta)
            if m1["cred_a"].agent_id != m1["id_a"]:
                raise SAQRError("M1 rejected: credential identity mismatch")
            self.trusted[m1["id_a"]] = m1["cred_a"]
        cred_a = self._peer(m1["id_a"])
        if cred_a.card_hash != m1["h_a"]:
            raise SAQRError("M1 rejected: card fingerprint mismatch")
        self.seen_nonces.add(m1["n_a"])

        ss_b = self._kem_sk.decapsulate(m1["ct_b"])
        ss_e, ct_e = mlkem.MLKEM768PublicKey.from_public_bytes(m1["epk"]).encapsulate()
        ss_a, ct_a = mlkem.MLKEM768PublicKey.from_public_bytes(cred_a.kem_pk).encapsulate()
        xb = x25519.X25519PrivateKey.generate()
        ss_x = xb.exchange(x25519.X25519PublicKey.from_public_bytes(m1["x_a"]))
        n_b = os.urandom(NONCE_LEN)
        x_b = x25519_pub(xb)
        tr = H(self._m1_bytes(m1), ct_e, ct_a, x_b, n_b)
        k_mac, sk = self._derive(ss_e, ss_x, ss_a, ss_b, m1["n_a"], n_b,
                                 m1["id_a"], self.id, cred_a.card_hash, self.cred.card_hash, tr)
        m2 = {"ct_e": ct_e, "ct_a": ct_a, "x_b": x_b, "n_b": n_b,
              "mac_b": mac(k_mac, b"B", tr)}
        return m2, _RespState(m1["id_a"], tr, k_mac, sk)

    # Phase 3, M3: A -> B
    def finish(self, m2: dict, st: _InitState) -> tuple[dict, Session]:
        peer = self._peer(st.peer)
        ss_e = st.esk.decapsulate(m2["ct_e"])
        ss_a = self._kem_sk.decapsulate(m2["ct_a"])
        ss_x = st.xa.exchange(x25519.X25519PublicKey.from_public_bytes(m2["x_b"]))
        tr = H(self._m1_bytes(st.m1), m2["ct_e"], m2["ct_a"], m2["x_b"], m2["n_b"])
        k_mac, sk = self._derive(ss_e, ss_x, ss_a, st.ss_b, st.m1["n_a"], m2["n_b"],
                                 self.id, st.peer, self.cred.card_hash, peer.card_hash, tr)
        if not hmac.compare_digest(m2["mac_b"], mac(k_mac, b"B", tr)):
            raise SAQRError("M2 rejected: MAC_B invalid (peer is not the real responder)")
        m3 = {"mac_a": mac(k_mac, b"A", tr)}
        return m3, self._session(st.peer, peer.card_hash, sk)

    def confirm(self, m3: dict, st: _RespState) -> Session:
        if not hmac.compare_digest(m3["mac_a"], mac(st.k_mac, b"A", st.tr)):
            raise SAQRError("M3 rejected: MAC_A invalid (peer is not the real initiator)")
        return self._session(st.peer, self._peer(st.peer).card_hash, st.sk)

    def _session(self, peer: str, h_peer: bytes, sk: bytes) -> Session:
        keys = kdf(sk, b"", PROTO + b"-session-keys", 64)
        return Session(self.id, peer, self.cred.card_hash, h_peer, keys[:32], keys[32:])

    # Phase 4, multi hop: signed delegation tokens
    def sign_delegation(self, tok: dict) -> bytes:
        return self._sig_gk.sign(canonical(tok))


def verify_chain(chain: list[tuple[dict, bytes, Credential]], vk_ta: bytes,
                 final_holder: Credential) -> None:
    """chain = [(Tok_AB, D_A, Cred_A), (Tok_BC, D_B, Cred_B), ...]"""
    prev_sig, prev_scope, prev_exp, prev_to = None, None, None, None
    for tok, sig, signer in chain:
        verify_credential(signer, vk_ta)
        try:
            mldsa.MLDSA65PublicKey.from_public_bytes(signer.sig_vk).verify(sig, canonical(tok))
        except InvalidSignature:
            raise SAQRError("delegation rejected: signature invalid")
        if bytes.fromhex(tok["h_from"]) != signer.card_hash:
            raise SAQRError("delegation rejected: signer is not the token issuer")
        if prev_sig is not None:
            if tok.get("parent") != H(prev_sig).hex():
                raise SAQRError("delegation rejected: chain link broken")
            if prev_to != signer.card_hash:
                raise SAQRError("delegation rejected: delegator was not the previous delegatee")
            if not set(tok["scope"]) <= set(prev_scope):
                raise SAQRError("delegation rejected: scope escalation")
            if tok["exp"] > prev_exp:
                raise SAQRError("delegation rejected: lifetime extended")
            if "redelegate" not in prev_scope:
                raise SAQRError("delegation rejected: parent forbids redelegation")
        if time.time() >= tok["exp"]:
            raise SAQRError("delegation rejected: expired")
        prev_sig, prev_scope, prev_exp = sig, tok["scope"], tok["exp"]
        prev_to = bytes.fromhex(tok["h_to"])
    if prev_to != final_holder.card_hash:
        raise SAQRError("delegation rejected: chain does not end at this agent")


def handshake(a: Agent, b: Agent, send_full_cred: bool = True) -> tuple[Session, Session]:
    m1, st_a = a.initiate(b.id, send_full_cred)
    m2, st_b = b.respond(m1)
    m3, sess_a = a.finish(m2, st_a)
    sess_b = b.confirm(m3, st_b)
    return sess_a, sess_b
