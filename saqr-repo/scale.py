"""
SAQR scalability experiments over HTTP (all agents are separate processes).

Exp 1  fan-out:     one orchestrator connects to N worker agents in turn
                    (first contact), then measures cached re-handshakes and
                    task round trips to every worker.
Exp 2  concurrent:  N client agents (N processes) hit ONE server agent at the
                    same moment: first-contact handshake + tasks each.

Run:  python scale.py            -> scale_results.json, scale_results.csv
"""
import csv
import json
import multiprocessing as mp
import os
import platform
import statistics as st
import time

from saqr_net import AgentNode, http, spawn, wait_up

TA = "http://127.0.0.1:8000"
NS = [2, 5, 10, 20]
R_HS = 20       # cached re-handshakes per worker
R_TASK = 50     # task round trips per worker
TASKS_EXP2 = 20


def ms(t0):
    return (time.perf_counter() - t0) * 1000


def mean_sd(xs):
    return round(st.mean(xs), 3), round(st.stdev(xs) if len(xs) > 1 else 0.0, 3)


# ----------------------------------------------------------------- exp 1
def exp_fanout(workers):
    rows = []
    for n in NS:
        urls = workers[:n]
        orch = AgentNode(f"orchestrator-{n}", TA)
        t_all = time.perf_counter()
        first, disc = [], []
        for u in urls:
            t0 = time.perf_counter(); pid = orch.discover(u); disc.append(ms(t0))
            t0 = time.perf_counter(); orch.connect(u, pid, True); first.append(ms(t0))
        setup_total = ms(t_all)
        cached, task, health = [], [], []
        for u in urls:
            peer_id = http("GET", u + "/.well-known/agent.json")["name"]
            for _ in range(R_HS):
                t0 = time.perf_counter(); orch.connect(u, peer_id, False); cached.append(ms(t0))
            for i in range(R_TASK):
                t0 = time.perf_counter(); orch.send_task(u, f"task {i}"); task.append(ms(t0))
            for _ in range(R_TASK):
                t0 = time.perf_counter(); http("GET", u + "/health"); health.append(ms(t0))
        rows.append({"N": n, "setup_total_ms": round(setup_total, 2),
                     "discovery_ms": mean_sd(disc), "handshake_first_ms": mean_sd(first),
                     "handshake_cached_ms": mean_sd(cached), "task_rtt_ms": mean_sd(task),
                     "http_only_rtt_ms": mean_sd(health)})
        print(f"[fan-out] N={n:2d}  setup {setup_total:8.1f} ms  "
              f"hs(first) {st.mean(first):6.2f}  hs(cached) {st.mean(cached):6.2f}  "
              f"task {st.mean(task):6.2f}  http-only {st.mean(health):5.2f} ms")
    return rows


# ----------------------------------------------------------------- exp 2
def _client(args):
    idx, server, start_at = args
    node = AgentNode(f"client-{idx}-{os.getpid()}", TA)
    peer = node.discover(server)
    while time.time() < start_at:
        time.sleep(0.001)
    t0 = time.perf_counter(); node.connect(server, peer, True); hs = ms(t0)
    rtts = []
    for i in range(TASKS_EXP2):
        t1 = time.perf_counter(); node.send_task(server, f"job {i}"); rtts.append(ms(t1))
    return hs, rtts, time.time()


def exp_concurrent(server):
    rows = []
    for n in NS:
        start_at = time.time() + 8 + n * 0.6           # time for every client process to start and register
        # "spawn" works on Windows, macOS and Linux
        with mp.get_context("spawn").Pool(n) as pool:
            res = pool.map(_client, [(i, server, start_at) for i in range(n)])
        wall = (max(r[2] for r in res) - start_at) * 1000
        hs = [r[0] for r in res]
        rtt = [x for r in res for x in r[1]]
        total_ops = n * (1 + TASKS_EXP2)
        rows.append({"N": n, "handshake_ms": mean_sd(hs), "task_rtt_ms": mean_sd(rtt),
                     "wall_ms": round(wall, 1),
                     "throughput_ops_per_s": round(total_ops / (wall / 1000), 1)})
        print(f"[concurrent] N={n:2d}  hs {st.mean(hs):7.2f} ms  task {st.mean(rtt):6.2f} ms  "
              f"wall {wall:7.1f} ms  {total_ops / (wall / 1000):7.1f} ops/s")
    return rows


if __name__ == "__main__":
    procs = [spawn("ta", "--port", "8000")]
    try:
        wait_up(TA, "/vk")
        workers = []
        for i in range(max(NS)):
            port = 8100 + i
            procs.append(spawn("agent", "--id", f"worker-{i}", "--port", str(port)))
            workers.append(f"http://127.0.0.1:{port}")
        procs.append(spawn("agent", "--id", "server", "--port", "8099"))
        for u in workers + ["http://127.0.0.1:8099"]:
            wait_up(u, "/health")

        env = {"machine": platform.machine(), "cpus": os.cpu_count(),
               "python": platform.python_version(), "transport": "HTTP/1.1 over localhost"}
        print("Environment:", env)
        out = {"environment": env, "fanout": exp_fanout(workers),
               "concurrent": exp_concurrent("http://127.0.0.1:8099")}
        with open("scale_results.json", "w") as f:
            json.dump(out, f, indent=2)
        with open("scale_results.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["experiment", "N", "metric", "mean_ms", "stdev_ms"])
            for r in out["fanout"]:
                for k in ("discovery_ms", "handshake_first_ms", "handshake_cached_ms",
                          "task_rtt_ms", "http_only_rtt_ms"):
                    w.writerow(["fan-out", r["N"], k, *r[k]])
                w.writerow(["fan-out", r["N"], "setup_total_ms", r["setup_total_ms"], ""])
            for r in out["concurrent"]:
                for k in ("handshake_ms", "task_rtt_ms"):
                    w.writerow(["concurrent", r["N"], k, *r[k]])
                w.writerow(["concurrent", r["N"], "wall_ms", r["wall_ms"], ""])
                w.writerow(["concurrent", r["N"], "throughput_ops_per_s", r["throughput_ops_per_s"], ""])
    finally:
        for p in procs:
            p.terminate()
