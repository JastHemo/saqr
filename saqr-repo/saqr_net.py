"""
SAQR over HTTP, in the style of the A2A protocol.

Each agent is its own HTTP server:
  GET  /.well-known/agent.json   Agent Card, with the SAQR credential attached
  POST /saqr/m1                  handshake message M1  -> returns M2
  POST /saqr/m3                  handshake message M3  -> session established
  POST /a2a                      JSON-RPC "message/send", body protected by SAQR
  GET  /health                   plain endpoint (to measure HTTP overhead alone)

The Trust Anchor is a separate HTTP service:
  GET  /vk                       TA public key (ML-DSA-65)
  POST /register                 Phase 1 registration -> credential

Usage:
  python saqr_net.py ta    --port 8000
  python saqr_net.py agent --id agent-B --port 8001 --ta http://127.0.0.1:8000
  python saqr_net.py demo          # starts TA + 2 agents, runs one exchange
"""
from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import threading
import time
import http.client as httpclient
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from saqr import Agent, Credential, SAQRError, TrustAnchor


# ------------------------------------------------------------ wire format

def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


def cred_to_json(c: Credential) -> dict:
    return {"agent_id": c.agent_id, "card_hash": b64(c.card_hash), "kem_pk": b64(c.kem_pk),
            "sig_vk": b64(c.sig_vk), "exp": c.exp, "sigma": b64(c.sigma)}


def cred_from_json(d: dict) -> Credential:
    return Credential(d["agent_id"], unb64(d["card_hash"]), unb64(d["kem_pk"]),
                      unb64(d["sig_vk"]), int(d["exp"]), unb64(d["sigma"]))


M1_BYTES = ("h_a", "epk", "x_a", "ct_b", "n_a")
M2_BYTES = ("ct_e", "ct_a", "x_b", "n_b", "mac_b")


def m1_to_json(m1: dict) -> dict:
    out = {k: b64(m1[k]) for k in M1_BYTES}
    out.update(id_a=m1["id_a"], ts_a=m1["ts_a"],
               cred_a=cred_to_json(m1["cred_a"]) if m1["cred_a"] else None)
    return out


def m1_from_json(d: dict) -> dict:
    m1 = {k: unb64(d[k]) for k in M1_BYTES}
    m1.update(id_a=d["id_a"], ts_a=int(d["ts_a"]),
              cred_a=cred_from_json(d["cred_a"]) if d["cred_a"] else None)
    return m1


# Persistent HTTP/1.1 connections (keep-alive), one per thread and peer, as
# real A2A clients use. Opening a new TCP connection for every request is slow
# on some systems (Windows loopback, antivirus inspection of new connections).
_LOCAL = threading.local()


def _conn(host: str, port: int, timeout: float) -> httpclient.HTTPConnection:
    pool = getattr(_LOCAL, "pool", None)
    if pool is None:
        pool = _LOCAL.pool = {}
    c = pool.get((host, port))
    if c is None or c.sock is None:
        c = httpclient.HTTPConnection(host, port, timeout=timeout)
        c.connect()                                  # raises if the peer is down: nothing cached
        c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        pool[(host, port)] = c
    return c


def http(method: str, url: str, obj: dict | None = None, timeout: float = 60) -> dict:
    u = urllib.parse.urlsplit(url)
    body = json.dumps(obj).encode() if obj is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    for attempt in (1, 2):                       # retry once on a stale connection
        c = _conn(u.hostname, u.port, timeout)
        c.sock.settimeout(timeout)
        try:
            c.request(method, u.path, body=body, headers=headers)
            r = c.getresponse()
            data = r.read()
            break
        except (ConnectionError, httpclient.HTTPException, OSError):
            c.close()
            _LOCAL.pool.pop((u.hostname, u.port), None)
            if attempt == 2:
                raise
    out = json.loads(data)
    if r.status != 200:
        raise SAQRError(f"{url}: {out.get('error', r.reason)}")
    return out


class JsonHandler(BaseHTTPRequestHandler):
    routes: dict = {}
    # Send headers and body as one segment, without Nagle delays: otherwise
    # delayed ACKs (notably on Windows) add several ms to every response.
    protocol_version = "HTTP/1.1"          # keep connections open between requests
    disable_nagle_algorithm = True
    wbufsize = 64 * 1024

    def log_message(self, *args):       # keep the console quiet
        pass

    def _reply(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, method: str):
        fn = self.routes.get((method, self.path))
        if fn is None:
            return self._reply(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n)) if n else None
            self._reply(200, fn(req))
        except SAQRError as e:
            self._reply(403, {"error": str(e)})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def serve(routes: dict, port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    handler = type("H", (JsonHandler,), {"routes": routes})
    # the stdlib default listen backlog is 5, which drops bursts of connections
    server_cls = type("S", (ThreadingHTTPServer,), {"request_queue_size": 256})
    srv = server_cls((host, port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------------------------------------------------------- Trust Anchor

def run_ta(port: int) -> ThreadingHTTPServer:
    ta = TrustAnchor()

    def register(req):
        cred = ta.register(req["agent_id"], req["card"], unb64(req["kem_pk"]), unb64(req["sig_vk"]))
        return cred_to_json(cred)

    return serve({("GET", "/vk"): lambda _: {"vk": b64(ta.vk)},
                  ("POST", "/register"): register}, port)


class RemoteTA:
    """Lets the existing Agent class register through the TA's HTTP API."""

    def __init__(self, url: str):
        self.url = url
        self.vk = unb64(http("GET", url + "/vk")["vk"])

    def register(self, agent_id, card, kem_pk, sig_vk, ttl=86400) -> Credential:
        return cred_from_json(http("POST", self.url + "/register", {
            "agent_id": agent_id, "card": card, "kem_pk": b64(kem_pk), "sig_vk": b64(sig_vk)}))


# ------------------------------------------------------------------ agent

class AgentNode:
    def __init__(self, agent_id: str, ta_url: str, port: int | None = None,
                 host: str = "127.0.0.1"):
        self.url = f"http://{host}:{port}" if port else None
        card = {"name": agent_id, "description": f"SAQR demo agent {agent_id}",
                "url": self.url or "client-only", "version": "1.0",
                "protocolVersion": "0.3.0",
                "skills": [{"id": "echo", "name": "Echo a task back"}]}
        self.agent = Agent(agent_id, card, RemoteTA(ta_url))
        self._lock = threading.Lock()
        self._pending = {}           # handle -> responder state
        self._sessions = {}          # sid -> Session (as responder)
        self.client_sessions = {}    # peer url -> (sid, Session) (as initiator)
        if port:
            self.server = serve({
                ("GET", "/.well-known/agent.json"): lambda _: self.published_card(),
                ("GET", "/health"): lambda _: {"ok": True},
                ("POST", "/saqr/m1"): self._on_m1,
                ("POST", "/saqr/m3"): self._on_m3,
                ("POST", "/a2a"): self._on_a2a,
            }, port, host)

    def published_card(self) -> dict:
        card = dict(self.agent.card)
        card["saqr_credential"] = cred_to_json(self.agent.cred)
        return card

    # ---- server side
    def _on_m1(self, req):
        m1 = m1_from_json(req)
        with self._lock:
            m2, st = self.agent.respond(m1)
            handle = m1["n_a"].hex()
            self._pending[handle] = st
        return {"handle": handle, "m2": {k: b64(m2[k]) for k in M2_BYTES}}

    def _on_m3(self, req):
        with self._lock:
            st = self._pending.pop(req["handle"], None)
        if st is None:
            raise SAQRError("M3 rejected: unknown handshake")
        sess = self.agent.confirm({"mac_a": unb64(req["mac_a"])}, st)
        with self._lock:
            self._sessions[req["handle"]] = sess
        return {"sid": req["handle"]}

    def _on_a2a(self, req):
        if req.get("method") != "message/send":
            raise SAQRError("unsupported JSON-RPC method")
        p = req["params"]["saqr"]
        sess = self._sessions.get(p["sid"])
        if sess is None:
            raise SAQRError("unknown session")
        body, tok = sess.recv_task({"ctr": p["ctr"], "ct": unb64(p["ct"])})
        out = sess.send_task(b"done: " + body, scope=["result"], tid=tok["tid"])
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "result": {"saqr": {"ctr": out["ctr"], "ct": b64(out["ct"])}}}

    # ---- client side
    def discover(self, peer_url: str) -> str:
        card = http("GET", peer_url + "/.well-known/agent.json")
        cred = cred_from_json(card.pop("saqr_credential"))
        self.agent.discover(card, cred)
        return cred.agent_id

    def connect(self, peer_url: str, peer_id: str, full_cred: bool = True) -> None:
        m1, st = self.agent.initiate(peer_id, full_cred)
        r = http("POST", peer_url + "/saqr/m1", m1_to_json(m1))
        m2 = {k: unb64(r["m2"][k]) for k in M2_BYTES}
        m3, sess = self.agent.finish(m2, st)
        sid = http("POST", peer_url + "/saqr/m3",
                   {"handle": r["handle"], "mac_a": b64(m3["mac_a"])})["sid"]
        self.client_sessions[peer_url] = (sid, sess)

    def send_task(self, peer_url: str, text: str) -> str:
        sid, sess = self.client_sessions[peer_url]
        m = sess.send_task(text.encode(), scope=["read"])
        r = http("POST", peer_url + "/a2a", {
            "jsonrpc": "2.0", "id": m["ctr"], "method": "message/send",
            "params": {"saqr": {"sid": sid, "ctr": m["ctr"], "ct": b64(m["ct"])}}})
        res = r["result"]["saqr"]
        body, _ = sess.recv_task({"ctr": res["ctr"], "ct": unb64(res["ct"])})
        return body.decode()


# -------------------------------------------------------------------- CLI

def wait_up(url: str, path: str, tries: int = 200):
    for _ in range(tries):
        try:
            return http("GET", url + path, timeout=2)
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"{url} did not start")


def spawn(*args) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, __file__, *args],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["ta", "agent", "demo"])
    ap.add_argument("--id")
    ap.add_argument("--port", type=int)
    ap.add_argument("--ta", default="http://127.0.0.1:8000")
    a = ap.parse_args()

    if a.role == "ta":
        run_ta(a.port)
        threading.Event().wait()
    elif a.role == "agent":
        AgentNode(a.id, a.ta, a.port)
        threading.Event().wait()
    else:
        procs = [spawn("ta", "--port", "8000")]
        try:
            wait_up("http://127.0.0.1:8000", "/vk")
            procs.append(spawn("agent", "--id", "agent-B", "--port", "8001"))
            b_url = "http://127.0.0.1:8001"
            wait_up(b_url, "/health")
            a = AgentNode("agent-A", "http://127.0.0.1:8000")
            peer = a.discover(b_url)
            print(f"Discovered {peer} at {b_url}; credential verified against the TA")
            a.connect(b_url, peer)
            print("SAQR handshake over HTTP: OK")
            print("Task reply:", a.send_task(b_url, "summarize the Q3 report"))

            # Spoofing over the network: Mallory registers legitimately as
            # herself, then serves agent-B's real card + credential at her URL.
            m_url = "http://127.0.0.1:8002"
            mallory = AgentNode("mallory", "http://127.0.0.1:8000", 8002)
            real_b_card = http("GET", b_url + "/.well-known/agent.json")
            mallory.published_card = lambda: real_b_card
            peer = a.discover(m_url)                   # passes: the card is genuine
            try:
                a.connect(m_url, peer)
                print("Spoofed agent-B: ACCEPTED  <-- PROBLEM")
            except SAQRError as e:
                print(f"Spoofed agent-B at {m_url}: rejected ({e})")
        finally:
            for p in procs:
                p.terminate()


if __name__ == "__main__":
    main()
