"""Checked registration and revocation for the SAQR prototype.

CheckedTA   issues a credential only after three proofs (POST /register/begin,
            then POST /register/finish):
              domain  the TA fetches a token and the Agent Card itself from the
                      address that the card names
              pk_X    the TA encapsulates to pk_X; the agent returns a MAC under
                      the shared secret
              vk_X    the agent signs the same challenge
            It also publishes a signed status list (GET /status) with a serial
            number, an issue time and the time of the next list. The list names
            revoked credentials by their hash. Any server may host a copy.

TrustNode   an ExtNode that registers this way, keeps the newest list, refuses a
            peer whose credential is revoked, and closes the sessions of a peer
            that is revoked later. Without a current list it refuses to connect.

The handshake messages of saqr.py are unchanged.
"""
import hmac, os, struct, threading, time, urllib.parse
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
import saqr_net as sn
from saqr import Agent, Credential, H, SAQRError, card_hash, enc, mac
from saqr_ext import ExtNode

CHALLENGE = "/.well-known/saqr-challenge"
CARD = "/.well-known/agent.json"


def cred_id(c: Credential) -> bytes:
    return H(b"SAQR-cred", c.to_bytes())


def reg_msg(token: bytes, agent_id: str, h: bytes, pk: bytes, vk: bytes, ct: bytes) -> bytes:
    return enc(b"SAQR-register", token, agent_id.encode(), h, pk, vk, ct)


def status_bytes(s: dict) -> bytes:
    return enc(b"SAQR-status", struct.pack(">QQQ", s["serial"], s["issued"], s["next"]), *s["revoked"])


def status_to_json(s: dict) -> dict:
    return dict(s, revoked=[sn.b64(x) for x in s["revoked"]], sigma=sn.b64(s["sigma"]))


def status_from_json(d: dict) -> dict:
    return dict(serial=int(d["serial"]), issued=int(d["issued"]), next=int(d["next"]),
                revoked=[sn.unb64(x) for x in d["revoked"]], sigma=sn.unb64(d["sigma"]))


def verify_status(s: dict, vk_ta: bytes) -> None:
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(vk_ta).verify(s["sigma"], status_bytes(s))
    except InvalidSignature:
        raise SAQRError("status list signature invalid")


class CheckedTA:
    def __init__(self, port: int, allowed=lambda url: True, status_ttl: int = 3600):
        self._gk = mldsa.MLDSA65PrivateKey.generate()
        self.vk = self._gk.public_key().public_bytes_raw()
        self.allowed, self.ttl = allowed, status_ttl     # allowed: which addresses the TA will fetch
        self._open, self._lock = {}, threading.Lock()
        self.owner, self.issued, self.revoked, self.serial = {}, {}, [], 0
        self.publish()
        self.server = sn.serve({("GET", "/vk"): lambda _: {"vk": sn.b64(self.vk)},
                                ("GET", "/status"): lambda _: status_to_json(self.status),
                                ("POST", "/register/begin"): self._begin,
                                ("POST", "/register/finish"): self._finish}, port)

    def publish(self):
        self.serial += 1; now = int(time.time())
        s = dict(serial=self.serial, issued=now, next=now + self.ttl, revoked=sorted(self.revoked))
        s["sigma"] = self._gk.sign(status_bytes(s)); self.status = s

    def revoke(self, c: Credential):
        self.revoked.append(cred_id(c)); self.publish()

    def _begin(self, r):
        pk, vk = sn.unb64(r["kem_pk"]), sn.unb64(r["sig_vk"])
        ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(pk).encapsulate()
        token = os.urandom(32); now = time.time()
        with self._lock:
            self._open = {k: v for k, v in self._open.items() if now - v[-1] < 60}
            self._open[token] = (r["agent_id"], r["card"], pk, vk, ss, ct, now)
        return {"token": sn.b64(token), "ct": sn.b64(ct)}

    def _finish(self, r):
        token = sn.unb64(r["token"])
        with self._lock:
            st = self._open.pop(token, None)              # a challenge works once
        if st is None or time.time() - st[-1] >= 60:
            raise SAQRError("registration rejected: unknown or expired challenge")
        agent_id, card, pk, vk, ss, ct, _ = st
        h = card_hash(card); m = reg_msg(token, agent_id, h, pk, vk, ct)
        if card.get("name") != agent_id:
            raise SAQRError("registration rejected: card names another agent")
        if not hmac.compare_digest(sn.unb64(r["mac"]), mac(ss, m)):
            raise SAQRError("registration rejected: no proof of the ML-KEM private key")
        try:
            mldsa.MLDSA65PublicKey.from_public_bytes(vk).verify(sn.unb64(r["sig"]), m)
        except InvalidSignature:
            raise SAQRError("registration rejected: no proof of the ML-DSA private key")
        u = urllib.parse.urlsplit(card.get("url", "")); base = f"{u.scheme}://{u.netloc}"
        if u.scheme not in ("http", "https") or not self.allowed(base):
            raise SAQRError("registration rejected: address not allowed")
        try:                                              # the TA looks at the address itself
            got = sn.http("GET", base + CHALLENGE, timeout=5)["token"]
            served = sn.http("GET", base + CARD, timeout=5)
        except (OSError, KeyError, ValueError, SAQRError):
            raise SAQRError("registration rejected: domain check failed")
        if got != sn.b64(H(m)) or card_hash(served) != h:
            raise SAQRError("registration rejected: domain check failed")
        if self.owner.setdefault(agent_id, base) != base:
            raise SAQRError("registration rejected: name belongs to another address")
        cred = Credential(agent_id, h, pk, vk, int(time.time()) + 86400)
        cred.sigma = self._gk.sign(cred.signed_part())
        return sn.cred_to_json(cred)


class _Local:                                             # lets Agent() start without a credential
    def __init__(self, vk): self.vk = vk
    def register(self, agent_id, card, kem_pk, sig_vk, ttl=0):
        return Credential(agent_id, card_hash(card), kem_pk, sig_vk, 0)


def prove(agent: Agent, ch: dict) -> tuple[dict, bytes]:
    token, ct = sn.unb64(ch["token"]), sn.unb64(ch["ct"]); c = agent.cred
    m = reg_msg(token, c.agent_id, c.card_hash, c.kem_pk, c.sig_vk, ct)
    return ({"token": ch["token"], "mac": sn.b64(mac(agent._kem_sk.decapsulate(ct), m)),
             "sig": sn.b64(agent._sig_gk.sign(m))}, H(m))


class TrustNode(ExtNode):
    """An agent that serves its card at http://127.0.0.1:<port>."""

    def __init__(self, agent_id: str, ta_url: str, port: int, ta_vk: bytes | None = None):
        self.ta_url = ta_url; self.challenge = b""; self.status = None
        vk = ta_vk or sn.unb64(sn.http("GET", ta_url + "/vk")["vk"])
        real, sn.RemoteTA = sn.RemoteTA, lambda url: _Local(vk)
        try: super().__init__(agent_id, ta_url, port)
        finally: sn.RemoteTA = real
        self.server.RequestHandlerClass.routes[("GET", CHALLENGE)] = lambda _: {"token": sn.b64(self.challenge)}
        self.register(); self.refresh_status()
        base = self.agent._peer

        def _peer(agent_id):
            c = base(agent_id); self.check(c); return c
        self.agent._peer = _peer

    def register(self):
        c = self.agent.cred
        body = {k: v for k, v in self.agent.card.items() if k != "saqr_credential"}
        ch = sn.http("POST", self.ta_url + "/register/begin", {"agent_id": c.agent_id, "card": body,
                     "kem_pk": sn.b64(c.kem_pk), "sig_vk": sn.b64(c.sig_vk)})
        proof, self.challenge = prove(self.agent, ch)
        self.agent.cred = sn.cred_from_json(sn.http("POST", self.ta_url + "/register/finish", proof))

    # ---- revocation
    def refresh_status(self, source: str | None = None):
        self.accept_status(status_from_json(sn.http("GET", (source or self.ta_url) + "/status")))

    def accept_status(self, s: dict):
        verify_status(s, self.agent.vk_ta)
        if self.status and s["serial"] < self.status["serial"]:
            raise SAQRError("status list is older than the one already seen")
        self.status, self._revoked = s, set(s["revoked"])
        gone = {n for n, c in list(self.agent.trusted.items()) if cred_id(c) in self._revoked}
        with self._lock:                                  # end running sessions too
            for sid in [k for k, v in self._sessions.items() if v.peer in gone]: self._sessions.pop(sid)
            for h in [k for k, v in self._pending.items() if v.peer in gone]: self._pending.pop(h)
        for u in [k for k, v in self.client_sessions.items() if v[1].peer in gone]: self.client_sessions.pop(u)

    def check(self, c: Credential):
        if self.status is None or time.time() >= self.status["next"]:
            raise SAQRError("no current status list")
        if cred_id(c) in self._revoked:
            raise SAQRError("peer credential is revoked")

    def discover(self, peer_url: str) -> str:
        n = super().discover(peer_url); self.agent._peer(n); return n
