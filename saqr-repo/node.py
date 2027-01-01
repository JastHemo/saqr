"""Server and client of the network comparison. Works between two machines too:
  python node.py server --host 0.0.0.0            (machine 1; creates ./pki first)
  python node.py client --host <ip of machine 1>  (machine 2; copy ./pki there)"""
import argparse, base64, http.client, json, os, pickle, socket, ssl, subprocess, sys, threading, time
from cryptography.hazmat.primitives.asymmetric import mldsa
import kemtls, saqr_net as sn
from saqr import Agent, TrustAnchor
from saqr_ext import ExtNode

HERE = os.path.dirname(os.path.abspath(__file__))
P = dict(ta=8000, saqr=8001, ec=8443, pq=8444, pqr=8445, kt=8446, saqrtls=8447, ktref=8448, ktback=8449)
TASK = "summarize the Q3 report"
RPC = {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": {
    "role": "user", "parts": [{"kind": "text", "text": TASK}]}}}


def pki(f):
    return os.path.join(HERE, "pki", f)


def no_auto_chain(c):
    """OpenSSL would add the root to the certificate message; stop that, so that
    TLS sends only its leaf certificate (SSL_MODE_NO_AUTO_CHAIN)."""
    import ctypes
    # the libssl that this Python really uses; None = linked into Python itself
    so = {l.split()[-1] for l in open("/proc/self/maps") if "libssl" in l}
    if not so:
        raise SystemExit("This Python has OpenSSL built in; use a conda-forge Python (see README.md).")
    lib = ctypes.CDLL(so.pop()); lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    p = ctypes.c_void_p.from_address(id(c) + object.__basicsize__).value
    assert lib.SSL_CTX_ctrl(p, 33, 8, None) & 8


def ctx(server, kind, mutual=True, tickets=0):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.check_hostname = False
    c.load_verify_locations(pki(f"{kind}-ca.pem"))
    if server or mutual:
        n = "server" if server else "client"
        c.load_cert_chain(pki(f"{kind}-{n}.pem"), pki(f"{kind}-{n}.key"))
    if server:
        c.num_tickets = tickets
        c.options |= ssl.OP_NO_TICKET            # stateful, i.e. short, tickets
        c.verify_mode = ssl.CERT_REQUIRED if mutual else ssl.CERT_NONE
        if kind == "ec":
            c.set_ecdh_curve("X25519")
    else:
        c.verify_mode = ssl.CERT_REQUIRED
        if kind == "ec":
            c.set_ecdh_curve("X25519")           # no post-quantum key share
    if sys.platform == "linux":
        no_auto_chain(c)
    return c


class TLSServer(sn.ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True

    def finish_request(self, req, addr):          # TLS handshake in the worker thread
        req.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with self.ctx.wrap_socket(req, server_side=True) as s:
            self.RequestHandlerClass(s, addr, self)
            try: s.unwrap()                       # clean shutdown keeps the session resumable
            except (OSError, ValueError): pass

    def handle_error(self, *a):
        if os.environ.get("DEBUG"):
            super().handle_error(*a)


def tls_serve(host, port, c, routes):
    s = TLSServer((host, port), type("H", (sn.JsonHandler,), {"routes": routes})); s.ctx = c
    threading.Thread(target=s.serve_forever, daemon=True).start()


def echo(req):
    t = req["params"]["message"]["parts"][0]["text"]
    return {"jsonrpc": "2.0", "id": req["id"], "result": {"message": {
        "role": "agent", "parts": [{"kind": "text", "text": "done: " + t}]}}}


def server(host):
    ta = TrustAnchor(); T = sn.serve
    def register(r):
        return sn.cred_to_json(ta.register(r["agent_id"], r["card"], sn.unb64(r["kem_pk"]), sn.unb64(r["sig_vk"])))
    T({("GET", "/vk"): lambda _: {"vk": sn.b64(ta.vk)}, ("POST", "/register"): register}, P["ta"], host)
    n = ExtNode("server", f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{P['ta']}", P["saqr"], host)
    r = {("POST", "/a2a"): echo}
    tls_serve(host, P["ec"], ctx(True, "ec"), r)
    tls_serve(host, P["pq"], ctx(True, "pq"), r)
    tls_serve(host, P["pqr"], ctx(True, "pq", tickets=1), r)
    tls_serve(host, P["saqrtls"], ctx(True, "pq", mutual=False), n.server.RequestHandlerClass.routes)
    ca = mldsa.MLDSA65PrivateKey.generate(); srv, cli = kemtls.Party("server", ca), kemtls.Party("client", ca)
    # hand the client its KEM key pair and certificate (test set-up only)
    b = sn.b64
    n.server.RequestHandlerClass.routes[("GET", "/setup/kemtls")] = lambda _: {
        "sk": b(cli.sk.private_bytes_raw()), "cert": b(cli.cert), "vk": b(ca.public_key().public_bytes_raw()),
        "pk_s": b(srv.sk.public_key().public_bytes_raw())}
    kemtls.serve(host, P["kt"], srv, lambda t: json.dumps(echo(json.loads(t))).encode())
    # reference KEMTLS (rustls fork by the KEMTLS authors); decrypted requests go to a local HTTP server
    T(r, P["ktback"], "127.0.0.1"); k = os.path.join(HERE, "kt")
    if os.path.exists(k + "/tlsserver"):
        subprocess.Popen(["./tlsserver", "--certs", "kem.crt", "--key", "kem.key", "--require-auth", "--auth", "client-ca.crt",
                          "-p", str(P["ktref"]), "forward", str(P["ktback"])], cwd=k, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
    print("ready", flush=True); threading.Event().wait()


class Client:
    def __init__(self, host):
        from cryptography.hazmat.primitives.asymmetric import mlkem
        self.h = host; self.u = f"http://{host}:{P['saqr']}"
        self.n = ExtNode(f"client-{os.getpid()}", f"http://{host}:{P['ta']}")
        self.peer = self.n.discover(self.u)
        self.n.connect(self.u, self.peer, True)          # server caches our credential
        d = {k: sn.unb64(v) for k, v in sn.http("GET", self.u + "/setup/kemtls").items()}
        self.kp = kemtls.Party.__new__(kemtls.Party)
        sk = d["sk"]
        self.kp.sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(sk)
        self.kp.cert, self.kp.vk, self.pk_s = d["cert"], mldsa.MLDSA65PublicKey.from_public_bytes(d["vk"]), d["pk_s"]
        self.c = {"ec": ctx(False, "ec"), "pq": ctx(False, "pq"), "s": ctx(False, "pq", mutual=False)}
        self.sess = None; self.ref = {}

    def tcp(self, port):
        s = socket.create_connection((self.h, port), timeout=60); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); return s

    def tls(self, port, c, sess=None, rpc=RPC):
        s = c.wrap_socket(self.tcp(port), server_hostname="server", session=sess)
        hc = http.client.HTTPConnection(self.h, port); hc.sock = s
        hc.request("POST", "/a2a", body=json.dumps(rpc).encode(), headers={"Content-Type": "application/json"})
        r = json.loads(hc.getresponse().read()); assert r["result"]["message"]["parts"][0]["text"] == "done: " + TASK
        return s

    def fresh(self):
        for c in getattr(sn._LOCAL, "pool", {}).values():
            c.close()
        sn._LOCAL.pool = {}

    # every method: from before the TCP connect to the verified reply to the first task
    # and return what closes the connection, which is not timed
    def ec_mtls(self): return self.tls(P["ec"], self.c["ec"]).close
    def pq_mtls(self): return self.tls(P["pq"], self.c["pq"]).close
    def pq_resumed(self):
        s = self.tls(P["pqr"], self.c["pq"], self.sess); ok = s.session_reused or self.sess is None
        self.sess = s.session; assert ok, "not resumed"
        return lambda: s.unwrap().close()
    def saqr_2req(self):
        self.fresh(); self.n.connect(self.u, self.peer, False); assert self.n.send_task(self.u, TASK) == "done: " + TASK; return self.fresh
    def saqr(self):
        self.fresh(); assert self.n.connect_task(self.u, self.peer, TASK) == "done: " + TASK; return self.fresh
    def saqr_first(self):
        self.fresh(); assert self.n.connect_task(self.u, self.peer, TASK, True) == "done: " + TASK; return self.fresh
    def saqr_in_tls(self):
        """SAQR (M3 with task) inside TLS that authenticates only the server"""
        self.fresh(); s = self.c["s"].wrap_socket(self.tcp(P["saqrtls"]), server_hostname="server")
        hc = http.client.HTTPConnection(self.h, P["saqr"]); hc.sock = s; sn._LOCAL.pool = {(self.h, P["saqr"]): hc}
        assert self.n.connect_task(self.u, self.peer, TASK) == "done: " + TASK; return self.fresh
    def kemtls(self):
        s = self.tcp(P["kt"]); assert b"done: " in kemtls.client(s, self.kp, json.dumps(RPC).encode()); return s.close
    def kemtls_pdk(self):
        s = self.tcp(P["kt"]); assert b"done: " in kemtls.client_pdk(s, self.kp, self.pk_s, json.dumps(RPC).encode()); return s.close

    def _ref(self, name, *extra):
        """The Rust client times itself, from before the TCP connect to the first bytes of the reply."""
        p = self.ref.get(name)
        if p is None:
            k = os.path.join(HERE, "kt"); body = json.dumps(RPC).encode()
            open(k + "/request", "wb").write(b"POST /a2a HTTP/1.1\r\nHost: server\r\nContent-Type: application/json\r\n"
                                             b"Content-Length: %d\r\n\r\n" % len(body) + body)
            self.log = open(k + f"/{name}.out", "w+b")
            p = self.ref[name] = subprocess.Popen(["./tlsclient", "--cafile", "kem-int.crt", "--auth-certs", "client.crt", "--auth-key", "client.key",
                                                   *extra, "-p", str(P["ktref"]), "--no-tickets", "--loops", "1000000", "server"],
                                                  cwd=k, env=dict(os.environ, REQ="request", ADDR=self.h), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True)
        p.stdin.write("\n"); p.stdin.flush()
        while True:
            l = p.stdout.readline(); assert l, "reference client ended"
            if l.startswith("T "): self.own = int(l[2:]) / 1000; break
        def done():
            while True:
                l = p.stdout.readline(); assert l
                if l.startswith("C"): return
        return done
    def kemtls_ref(self): return self._ref("kemtls_ref")
    def kemtls_pdk_ref(self): return self._ref("kemtls_pdk_ref", "--cached-certs", "kem.crt")


ALL = ["kemtls_ref", "kemtls_pdk_ref", "ec_mtls", "pq_mtls", "pq_resumed", "kemtls", "kemtls_pdk", "saqr", "saqr_2req", "saqr_first", "saqr_in_tls"]


def devbytes(dev):
    for l in open("/proc/net/dev"):
        if l.strip().startswith(dev + ":"):
            f = l.split(":")[1].split(); return int(f[0]), int(f[1]), int(f[8]), int(f[9])


def client(host, n, dev, out, cc_free=0.0):
    c = Client(host); T = {v: [] for v in ALL}
    for v in ALL:
        for _ in range(3): getattr(c, v)()()
    B = {}
    if dev:                                             # wire bytes, 20 connections each
        for v in ALL:
            time.sleep(1); a = devbytes(dev)
            for _ in range(20): getattr(c, v)()()
            time.sleep(1); b = devbytes(dev)
            d = [(y - x) / 20 for x, y in zip(a, b)]
            B[v] = {"ip_bytes": d[0] + d[2] - 14 * (d[1] + d[3]), "packets": d[1] + d[3]}
    for i in range(n):                                  # interleaved, rotating order
        for v in ALL[i % len(ALL):] + ALL[:i % len(ALL)]:
            c.own = None; t = time.perf_counter(); done = getattr(c, v)(); t = (time.perf_counter() - t) * 1e3
            T[v].append(t if c.own is None else c.own); done()
    json.dump({"ms": T, "wire": B}, open(out, "w"))


if __name__ == "__main__":
    a = argparse.ArgumentParser(); a.add_argument("role"); a.add_argument("--host", default="127.0.0.1")
    a.add_argument("-n", type=int, default=100); a.add_argument("--dev"); a.add_argument("--out", default="net.json")
    a = a.parse_args()
    server(a.host) if a.role == "server" else client(a.host, a.n, a.dev, a.out)
