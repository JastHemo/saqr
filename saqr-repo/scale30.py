"""Repeats of the scalability experiments. python scale30.py RUNS OUT.json
Every run starts a new Trust Anchor, 20 workers and one server, and takes the
group sizes in random order. In the concurrent part each client process first
makes a cold handshake (its own first one), then, after all clients have
finished their tasks, a warm one; both are released by a barrier.
The position of a group size in its run is recorded, so that the effect of a
server that has not handled a handshake yet can be separated from group size."""
import json, multiprocessing as mp, os, random, statistics as st, sys, time
from saqr_net import AgentNode, http, spawn, wait_up
TA = "http://127.0.0.1:8000"; NS = [2, 5, 10, 20]; SRV = "http://127.0.0.1:8099"
now = time.perf_counter
def ms(t): return (now() - t) * 1e3

def fanout(workers, n, k):
    o = AgentNode(f"orch-{n}-{k}-{os.getpid()}", TA); r = dict(first=[], cached=[], task=[], http=[])
    ids = [o.discover(u) for u in workers[:n]]
    for u, i in zip(workers, ids): t = now(); o.connect(u, i, True); r["first"].append(ms(t))
    for u, i in zip(workers, ids):
        for _ in range(20): t = now(); o.connect(u, i, False); r["cached"].append(ms(t))
        for j in range(50): t = now(); o.send_task(u, f"task {j}"); r["task"].append(ms(t))
        for _ in range(50): t = now(); http("GET", u + "/health"); r["http"].append(ms(t))
    return r

def client(i, bar, q):
    n = AgentNode(f"c{i}-{os.getpid()}", TA); p = n.discover(SRV); out = {}
    for phase in ("cold", "warm"):
        bar.wait(); w0 = time.time(); t = now(); n.connect(SRV, p, True); h = ms(t); x = []
        for j in range(20): t = now(); n.send_task(SRV, f"job {j}"); x.append(ms(t))
        out[phase] = (h, x, w0, time.time())
    q.put(out)

def concurrent(n):
    c = mp.get_context("spawn"); bar, q = c.Barrier(n), c.Queue()
    P = [c.Process(target=client, args=(i, bar, q)) for i in range(n)]
    for p in P: p.start()
    R = [q.get(timeout=120) for _ in P]
    for p in P: p.join()
    o = {}
    for ph in ("cold", "warm"):
        wall = max(r[ph][3] for r in R) - min(r[ph][2] for r in R)
        o[ph] = dict(hs=[r[ph][0] for r in R], task=[x for r in R for x in r[ph][1]], ops=n * 21 / wall)
    return o

if __name__ == "__main__":
    runs, out = int(sys.argv[1]), sys.argv[2]; rng = random.Random(1); D = []
    for k in range(runs):
        ps = [spawn("ta", "--port", "8000")]
        try:
            wait_up(TA, "/vk"); W = [f"http://127.0.0.1:{8100+i}" for i in range(20)]
            ps += [spawn("agent", "--id", f"w{i}", "--port", str(8100 + i)) for i in range(20)] + [spawn("agent", "--id", "server", "--port", "8099")]
            for u in W + [SRV]: wait_up(u, "/health")
            a, b = rng.sample(NS, 4), rng.sample(NS, 4)
            r = dict(run=k, fanout={n: fanout(W, n, k) for n in a}, order_fanout=a, order_conc=b, conc={n: concurrent(n) for n in b}); D.append(r)
            json.dump(D, open(out, "w")); print(k, b, [round(st.mean(r["conc"][n]["cold"]["hs"]), 1) for n in NS], [round(st.mean(r["conc"][n]["warm"]["hs"]), 1) for n in NS], flush=True)
        finally:
            for p in ps: p.terminate()
            for p in ps: p.wait()
        from saqr_net import _LOCAL; _LOCAL.pool = {}
