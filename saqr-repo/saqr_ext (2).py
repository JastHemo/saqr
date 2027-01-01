"""Extensions of the SAQR prototype used by the additional experiments.

ExtNode changes nothing in the cryptography of saqr.py. It adds
  * POST /saqr/m3t   M3 and the first protected task in one request: B verifies
                     M3 before it touches the task, exactly as with two requests
  * expiry of a CACHED credential is checked on every use (saqr.py checks it
    only when the credential is first verified)
  * half-open handshakes are discarded after PENDING_TTL seconds, and nonces
    are forgotten once their timestamp could no longer be accepted
"""
import time
import saqr_net as sn
from saqr import DELTA_T, SAQRError

PENDING_TTL = 30


class ExtNode(sn.AgentNode):
    def __init__(self, *a, **k):
        self._born, self._nonce_t = {}, {}
        super().__init__(*a, **k)
        ag, base = self.agent, self.agent._peer

        def _peer(agent_id):
            c = base(agent_id)
            if time.time() >= c.exp:
                ag.trusted.pop(agent_id, None)
                raise SAQRError("cached credential expired: run discovery again")
            return c
        ag._peer = _peer
        if self.url:
            self.server.RequestHandlerClass.routes[("POST", "/saqr/m3t")] = self._on_m3t

    def _on_m1(self, req):
        now = time.time()
        with self._lock:
            for h in [h for h, t in self._born.items() if now - t > PENDING_TTL]:
                self._born.pop(h); self._pending.pop(h, None)
            for n in [n for n, t in self._nonce_t.items() if now - t > 2 * DELTA_T + 1]:
                self._nonce_t.pop(n); self.agent.seen_nonces.discard(n)
        out = super()._on_m1(req)
        with self._lock:
            self._born[out["handle"]] = now
            self._nonce_t[bytes.fromhex(out["handle"])] = now
        return out

    def _on_m3(self, req):
        out = super()._on_m3(req)
        with self._lock:
            self._born.pop(req["handle"], None)
        return out

    def _on_m3t(self, req):
        sid = self._on_m3(req)["sid"]
        return self._on_a2a(dict(req["rpc"], params={"saqr": dict(req["rpc"]["params"]["saqr"], sid=sid)}))

    # client: handshake with the first task attached to M3
    def connect_task(self, url, peer_id, text, full_cred=False):
        m1, st = self.agent.initiate(peer_id, full_cred)
        r = sn.http("POST", url + "/saqr/m1", sn.m1_to_json(m1))
        m3, sess = self.agent.finish({k: sn.unb64(r["m2"][k]) for k in sn.M2_BYTES}, st)
        m = sess.send_task(text.encode(), scope=["read"])
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "message/send",
               "params": {"saqr": {"ctr": m["ctr"], "ct": sn.b64(m["ct"])}}}
        res = sn.http("POST", url + "/saqr/m3t", {"handle": r["handle"], "mac_a": sn.b64(m3["mac_a"]),
                                                    "rpc": rpc})["result"]["saqr"]
        self.client_sessions[url] = (r["handle"], sess)
        return sess.recv_task({"ctr": res["ctr"], "ct": sn.unb64(res["ct"])})[0].decode()
