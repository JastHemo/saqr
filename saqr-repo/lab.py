"""Two network namespaces joined by link.c. Linux, root. python lab.py NAME n delay_us rate_kbit loss"""
import ctypes, fcntl, os, signal, socket, struct, subprocess, sys, time
from pyroute2 import IPRoute
D = os.path.dirname(os.path.abspath(__file__))
name, n, delay, rate, loss = sys.argv[1:6]
SELF = [sys.executable, os.path.abspath(__file__)]


def offload(dev):                                     # one frame on the wire = one segment
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for cmd in (0x17, 0x15, 0x1f, 0x24, 0x2c):        # tx csum, rx csum, TSO, GSO, GRO off
        buf = ctypes.create_string_buffer(struct.pack("II", cmd, 0))
        try: fcntl.ioctl(s, 0x8946, struct.pack("16sP", dev.encode(), ctypes.addressof(buf)))
        except OSError: pass


def inside(role):                                     # runs in its own namespace
    os.unshare(os.CLONE_NEWNET); print("ns", flush=True); sys.stdin.readline()
    ip = IPRoute(); dev = "vA" if role == "client" else "vB"; me, peer = ("10.9.0.1", "10.9.0.2") if role == "client" else ("10.9.0.2", "10.9.0.1")
    i = ip.link_lookup(ifname=dev)[0]; offload(dev)
    ip.addr("add", index=i, address=me, prefixlen=24); ip.link("set", index=i, state="up"); ip.link("set", index=ip.link_lookup(ifname="lo")[0], state="up")
    macs = {"vA": "02:00:00:00:00:0a", "vB": "02:00:00:00:00:0b"}
    ip.neigh("add", dst=peer, lladdr=macs["vB" if dev == "vA" else "vA"], ifindex=i, state=0x80)
    open("/proc/sys/net/ipv4/tcp_no_metrics_save", "w").write("1")
    assert open("/proc/sys/net/ipv4/tcp_congestion_control").read().strip() == "cubic", "set the host default to cubic first"
    a = [sys.executable, "node.py", role, "--host", "10.9.0.2"]
    if role == "client": a += ["-n", n, "--dev", dev, "--out", f"net_{name}.json"]
    os.chdir(D); os.execv(sys.executable, a)


if len(sys.argv) > 6: inside(sys.argv[6])
ip = IPRoute()
for x in ("fA", "fB"):
    for i in ip.link_lookup(ifname=x): ip.link("del", index=i)
P = {}
for role in ("server", "client"):
    P[role] = subprocess.Popen(SELF + sys.argv[1:6] + [role], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); assert P[role].stdout.readline() == "ns\n"
for f, v, role, m in (("fA", "vA", "client", "0a"), ("fB", "vB", "server", "0b")):
    ip.link("add", ifname=f, kind="veth", peer={"ifname": v, "address": f"02:00:00:00:00:{m}"})
    ip.link("set", index=ip.link_lookup(ifname=v)[0], net_ns_pid=P[role].pid); offload(f); ip.link("set", index=ip.link_lookup(ifname=f)[0], state="up")
L = subprocess.Popen([D + "/link", "fA", "fB", delay, rate, loss, "1"], stdout=subprocess.PIPE, text=True); L.stdout.readline()
try:
    P["server"].stdin.write("\n"); P["server"].stdin.flush(); assert P["server"].stdout.readline() == "ready\n"
    P["client"].stdin.write("\n"); P["client"].stdin.flush(); print(name, "exit", P["client"].wait())
finally:
    for p in (*P.values(), L): p.kill()
