"""KEMTLS-style mutual authentication, written for this comparison.

It follows the message pattern of KEMTLS (Schwabe, Stebila, Wiggers 2020) with
client authentication, and of KEMTLS-PDK (2021) with proactive client
authentication, using the same library, primitives and hybrid X25519 share as
SAQR. It is NOT a TLS stack: records, extensions and X.509 are replaced by
length-prefixed frames and a compact certificate, so its bytes are a lower
bound for a real KEMTLS deployment.
"""
import os, socket, struct, threading, time
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from saqr import H, _split, enc, kdf, mac

PK = mlkem.MLKEM768PublicKey.from_public_bytes
XP = x25519.X25519PublicKey.from_public_bytes


class Party:
    def __init__(self, name, ca):
        self.sk = mlkem.MLKEM768PrivateKey.generate()
        tbs = enc(name.encode().ljust(16), self.sk.public_key().public_bytes_raw(),
                  struct.pack(">Q", int(time.time()) + 86400))
        self.cert, self.vk = enc(tbs, ca.sign(tbs)), ca.public_key()


def check_cert(cert, vk):
    tbs, sig = _split(cert, 2)
    vk.verify(sig, tbs)
    _, pk, exp = _split(tbs, 3)
    assert time.time() < struct.unpack(">Q", exp)[0]
    return pk


def send(s, *f):
    b = enc(*f)
    s.sendall(struct.pack(">I", len(b)) + b)


def recv(s, n):
    def rd(k):
        b = bytearray()
        while len(b) < k:
            c = s.recv(k - len(b))
            if not c:
                raise ConnectionError
            b += c
        return bytes(b)
    return _split(rd(struct.unpack(">I", rd(4))[0]), n)


class Keys:
    """Key schedule: every new secret and message is hashed in."""
    def __init__(self):
        self.k, self.tr, self.n = b"\0" * 32, b"", 0

    def mix(self, ss, *msg):
        self.tr = H(self.tr, *msg)
        self.k = kdf(self.k + ss, b"", enc(b"KT", self.tr), 32)

    def seal(self, d):
        self.n += 1
        return AESGCM(self.k).encrypt(struct.pack(">IQ", 0, self.n), d, None)

    def open(self, d):
        self.n += 1
        return AESGCM(self.k).decrypt(struct.pack(">IQ", 0, self.n), d, None)

    def fin(self, who):
        return mac(self.k, who, self.tr)


def _eph():
    e, x = mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    return e, x, e.public_key().public_bytes_raw(), x.public_key().public_bytes_raw()


def client(s, me, task):
    e, x, epk, xa = _eph(); n = os.urandom(32); K = Keys()
    send(s, b"F", epk, xa, n)
    cte, xb, nb, c = recv(s, 4)
    K.mix(e.decapsulate(cte) + x.exchange(XP(xb)), epk, xa, n, cte, xb, nb)
    cert_s = K.open(c); pk_s = check_cert(cert_s, me.vk)
    ss_s, ct_s = PK(pk_s).encapsulate()
    a = K.seal(ct_s); K.mix(ss_s, cert_s, ct_s); b = K.seal(me.cert)
    send(s, a, b)
    (c,) = recv(s, 1); ct_c = K.open(c)
    K.mix(me.sk.decapsulate(ct_c), me.cert, ct_c)
    send(s, K.fin(b"c"), K.seal(task))
    f, r = recv(s, 2)
    assert f == K.fin(b"s")
    return K.open(r)


def client_pdk(s, me, pk_s, task):
    e, x, epk, xa = _eph(); n = os.urandom(32); K = Keys()
    ss_s, ct_s = PK(pk_s).encapsulate()
    K.mix(ss_s, epk, xa, n, ct_s)
    send(s, b"P", epk, xa, n, ct_s, K.seal(me.cert))
    cte, xb, nb, ct_c, f = recv(s, 5)
    K.mix(e.decapsulate(cte) + x.exchange(XP(xb)) + me.sk.decapsulate(ct_c), me.cert, cte, xb, nb, ct_c)
    assert f == K.fin(b"s")
    send(s, K.fin(b"c"), K.seal(task))
    return K.open(recv(s, 1)[0])


def _resp(epk, xa):
    sse, cte = PK(epk).encapsulate(); x = x25519.X25519PrivateKey.generate()
    return cte, x.public_key().public_bytes_raw(), sse + x.exchange(XP(xa)), os.urandom(32)


def handle(s, me, app):
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        # both hello types have a different number of fields: read raw and split
        hdr = b""
        while len(hdr) < 4:
            hdr += s.recv(4 - len(hdr))
        ln, buf = struct.unpack(">I", hdr)[0], bytearray()
        while len(buf) < ln:
            buf += s.recv(ln - len(buf))
        K = Keys()
        if bytes(buf[4:5]) == b"F":
            _, epk, xa, n = _split(bytes(buf), 4)
            cte, xb, ss, nb = _resp(epk, xa)
            K.mix(ss, epk, xa, n, cte, xb, nb)
            send(s, cte, xb, nb, K.seal(me.cert))
            a, b = recv(s, 2)
            ct_s = K.open(a); K.mix(me.sk.decapsulate(ct_s), me.cert, ct_s)
            cert_c = K.open(b); ss_c, ct_c = PK(check_cert(cert_c, me.vk)).encapsulate()
            c = K.seal(ct_c); K.mix(ss_c, cert_c, ct_c); send(s, c)
            f, t = recv(s, 2)
            assert f == K.fin(b"c")
            r = K.open(t); sf = K.fin(b"s"); send(s, sf, K.seal(app(r)))
        else:
            _, epk, xa, n, ct_s, c = _split(bytes(buf), 6)
            K.mix(me.sk.decapsulate(ct_s), epk, xa, n, ct_s)
            cert_c = K.open(c); ss_c, ct_c = PK(check_cert(cert_c, me.vk)).encapsulate()
            cte, xb, ss, nb = _resp(epk, xa)
            K.mix(ss + ss_c, cert_c, cte, xb, nb, ct_c)
            send(s, cte, xb, nb, ct_c, K.fin(b"s"))
            f, t = recv(s, 2)
            assert f == K.fin(b"c")
            send(s, K.seal(app(K.open(t))))
    finally:
        s.close()


def serve(host, port, me, app):
    L = socket.create_server((host, port), backlog=256)

    def loop():
        while True:
            c, _ = L.accept()
            threading.Thread(target=handle, args=(c, me, app), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
