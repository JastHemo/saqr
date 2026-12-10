"""
Paper-ready figures from results.csv (bench.py) and scale_results.json (scale.py).
Writes figures/*.png (300 dpi) and figures/*.pdf (vector, for LaTeX/Overleaf).
Run:  python charts.py
"""
import csv
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Paper mode: SAQR_PAPER=1 drops the in-figure titles (journals put the caption
# under the figure) and writes to figures_paper/ instead of figures/.
import os as _os
import matplotlib.figure as _mf
PAPER = bool(_os.environ.get("SAQR_PAPER"))
FIGDIR = "figures_paper" if PAPER else "figures"
if PAPER:
    _mf.Figure.suptitle = lambda self, *a, **k: None
_os.makedirs(FIGDIR, exist_ok=True)
import matplotlib.ticker

BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
GRAY, INK, MUTED, GRID, AXIS = "#9a9a9a", "#1a1a1a", "#5c5c5c", "#e7e7e7", "#c2c2c2"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": AXIS,
    "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "axes.axisbelow": True, "legend.frameon": False,
})
os.makedirs("figures", exist_ok=True)


def save(fig, name):
    fig.tight_layout()
    fig.savefig(f"{FIGDIR}/{name}.png", dpi=300, facecolor="white")
    fig.savefig(f"{FIGDIR}/{name}.pdf", facecolor="white")
    plt.close(fig)


# ---------------------------------------------------------------- data
ops, sizes = {}, {}
with open("results.csv") as f:
    for r in csv.DictReader(f):
        if r["operation"].startswith("size: "):
            sizes[r["operation"][6:]] = int(float(r["mean_ms"]))
        else:
            ops[r["operation"]] = float(r["mean_ms"])
scale = json.load(open("scale_results.json"))

# ------------------------------------------- Fig 1: computation cost
labels = [
    ("Full SAQR handshake, first contact (A+B)", "Full handshake, first contact (A+B)", BLUE),
    ("Full SAQR handshake, cached (A+B)", "Full handshake, cached creds (A+B)", BLUE),
    ("ML-DSA-65 Sign (registration / delegation only)", "ML-DSA-65 Sign", BLUE),
    ("ML-DSA-65 Verify", "ML-DSA-65 Verify", BLUE),
    ("ML-KEM-768 KeyGen", "ML-KEM-768 KeyGen", BLUE),
    ("ML-KEM-768 Decaps", "ML-KEM-768 Decaps", BLUE),
    ("ML-KEM-768 Encaps", "ML-KEM-768 Encaps", BLUE),
    ("X25519 KeyGen + DH", "X25519 KeyGen+DH", BLUE),
    ("RSA-2048 Sign (classical)", "[baseline] RSA-2048 Sign", GRAY),
    ("RSA-2048 Verify (classical)", "[baseline] RSA-2048 Verify", GRAY),
    ("ECDSA P-256 Sign (classical)", "[baseline] ECDSA P-256 Sign", GRAY),
    ("ECDSA P-256 Verify (classical)", "[baseline] ECDSA P-256 Verify", GRAY),
]
fig, ax = plt.subplots(figsize=(7.2, 4.2))
ys = list(range(len(labels)))[::-1]
vals = [ops[k] for _, k, _ in labels]
ax.barh(ys, vals, color=[c for *_, c in labels], height=0.62)
for y, v in zip(ys, vals):
    ax.text(v + 0.012, y, f"{v:.3f}", va="center", fontsize=8, color=INK)
ax.set_yticks(ys, [l for l, *_ in labels])
ax.set_xlabel("Mean time (ms), 1,000 runs per operation, 200 per handshake")
ax.set_xlim(0, max(vals) * 1.18)
ax.grid(axis="y", visible=False)
fig.suptitle(f"A full SAQR handshake (both agents) takes {ops['Full handshake, cached creds (A+B)']:.2f} ms; no signature on the handshake path",
             x=0.01, ha="left", fontsize=10, color=INK)
from matplotlib.patches import Patch
ax.legend(handles=[Patch(color=BLUE, label="SAQR / post-quantum"),
                   Patch(color=GRAY, label="Classical baseline")],
          loc="lower right", fontsize=8)
save(fig, "fig1_computation_cost")

# ------------------------------------------ Fig 2: communication cost
m1_first, m1_cached = sizes["M1 (first contact, full Cred_A)"], sizes["M1 (cached, ID_A + h_A)"]
m2, m3 = sizes["M2"], sizes["M3"]
rows = [("First contact", m1_first), ("Cached credential", m1_cached)]
fig, ax = plt.subplots(figsize=(7.2, 2.4))
for i, (name, m1) in enumerate(rows[::-1]):
    left = 0
    for part, w, c in (("M1", m1, BLUE), ("M2", m2, ORANGE), ("M3", m3, AQUA)):
        ax.barh(i, w, left=left, color=c, height=0.55, edgecolor="white", linewidth=1.5,
                label=part if (i == 0 and part != "M3") else None)
        if w > 600:
            ax.text(left + w / 2, i, f"{part}\n{w:,} B", ha="center", va="center",
                    fontsize=7.5, color="white")
        left += w
    ax.text(left + 120, i, f"{left:,} B total", va="center", fontsize=8.5, color=INK,
            fontweight="bold")
ax.set_yticks([0, 1], [r[0] for r in rows[::-1]])
ax.set_xlabel("Bytes on the wire (payload fields, from FIPS 203/204 sizes)")
ax.set_xlim(0, (m1_first + m2 + m3) * 1.22)
ax.grid(axis="y", visible=False)
ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
ax.legend(loc="lower right", ncol=2, fontsize=8)
fig.suptitle("Caching the credential cuts the handshake from 11.1 KB to 4.7 KB (M3 adds only 32 B)",
             x=0.01, ha="left", fontsize=10, color=INK)
save(fig, "fig2_communication_cost")

# ------------------------------------------- Fig 3: fan-out latency
fo = scale["fanout"]
N = [r["N"] for r in fo]
fig, ax = plt.subplots(figsize=(7.2, 3.4))
series = [("Handshake, first contact", "handshake_first_ms", BLUE),
          ("Handshake, cached", "handshake_cached_ms", ORANGE),
          ("Protected task round trip", "task_rtt_ms", AQUA),
          ("Plain HTTP round trip (no SAQR)", "http_only_rtt_ms", GRAY)]
for name, key, c in series:
    y = [r[key][0] for r in fo]
    ax.plot(N, y, color=c, lw=2, marker="o", ms=5, label=name)
    ax.text(N[-1] + 0.4, y[-1], f"{y[-1]:.2f} ms", va="center", fontsize=8, color=INK)
ax.set_xticks(N)
ax.set_xlim(1, 23.5)
ax.set_ylim(0, max(r[k][0] for r in fo for _, k, _ in series) * 1.45)
ax.set_xlabel("Number of worker agents the orchestrator connects to")
ax.set_ylabel("Mean latency per operation (ms)")
ax.legend(loc="upper left", fontsize=8, ncol=2)
fig.suptitle("Per-agent latency stays flat as the orchestrator connects to more agents",
             x=0.01, ha="left", fontsize=10, color=INK)
save(fig, "fig3_fanout_latency")

# ------------------------------- Fig 4: one server under concurrent load
co = scale["concurrent"]
N = [r["N"] for r in co]
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 3.0))
for name, key, c in (("Handshake", "handshake_ms", BLUE), ("Task round trip", "task_rtt_ms", ORANGE)):
    y = [r[key][0] for r in co]
    a1.plot(N, y, color=c, lw=2, marker="o", ms=5, label=name)
a1.set_xticks(N); a1.set_ylim(0, None)
a1.set_xlabel("Concurrent client agents"); a1.set_ylabel("Mean latency (ms)")
a1.set_title("(a) Latency under simultaneous load", loc="left", fontsize=9)
a1.legend(fontsize=8)
tp = [r["throughput_ops_per_s"] for r in co]
a2.bar([str(n) for n in N], tp, color=BLUE, width=0.6)
for i, v in enumerate(tp):
    a2.text(i, v + max(tp) * 0.02, f"{v:,.0f}", ha="center", fontsize=8, color=INK)
a2.set_ylim(0, max(tp) * 1.18)
a2.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
a2.grid(axis="x", visible=False)
a2.set_xlabel("Concurrent client agents"); a2.set_ylabel("Operations per second")
a2.set_title("(b) Server throughput", loc="left", fontsize=9)
cpus = scale["environment"]["cpus"]
fig.suptitle(f"One server agent peaks at {max(tp):,.0f} ops/s on {cpus} CPU cores",
             x=0.01, ha="left", fontsize=10, color=INK)
save(fig, "fig4_concurrent_load")

print("Wrote:", sorted(os.listdir(FIGDIR)))


# ------------------------- Fig 5: protocol-level comparison (headline figure)
rows = list(csv.DictReader(open("compare_results.csv")))
short = {"X25519 + ECDSA P-256": "Classical\nX25519 + ECDSA",
         "X25519 + RSA-2048": "Classical\nX25519 + RSA-2048",
         "ML-KEM-768 + ML-DSA-65 (signed PQ)": "Signed PQ\nML-KEM + ML-DSA",
         "SAQR (KEM-authenticated, hybrid)": "SAQR\n(this work)"}
names = [short[r["protocol"]] for r in rows]
cols = [GRAY if r["quantum_safe"] == "False" else (BLUE if r["protocol"].startswith("SAQR") else ORANGE)
        for r in rows]
ms_ = [float(r["mean_ms"]) for r in rows]
sd_ = [float(r["stdev_ms"]) for r in rows]
by_ = [int(r["bytes"]) for r in rows]
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.4, 3.3), sharey=True)
ys = list(range(len(rows)))[::-1]
a1.barh(ys, ms_, xerr=sd_, color=cols, height=0.6,
        error_kw={"ecolor": MUTED, "elinewidth": 0.8, "capsize": 2})
for y, v, s in zip(ys, ms_, sd_):
    a1.text(v + s + 0.05, y, f"{v:.2f} ms", va="center", fontsize=8, color=INK)
a1.set_yticks(ys, names)
a1.set_xlim(0, max(m + s for m, s in zip(ms_, sd_)) * 1.35)
a1.set_xlabel("Computation, both agents (ms, mean ± sd)")
a1.set_title("(a) Handshake computation", loc="left", fontsize=9)
a1.grid(axis="y", visible=False)
a2.barh(ys, by_, color=cols, height=0.6)
for y, v in zip(ys, by_):
    a2.text(v + 150, y, f"{v:,} B", va="center", fontsize=8, color=INK)
a2.set_xlim(0, max(by_) * 1.3)
a2.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1000:.0f}k"))
a2.set_xlabel("Bytes per handshake (cached credentials)")
a2.set_title("(b) Communication", loc="left", fontsize=9)
a2.grid(axis="y", visible=False)
fig.legend(handles=[Patch(color=BLUE, label="SAQR (quantum-safe, no signatures)"),
                    Patch(color=ORANGE, label="Quantum-safe baseline"),
                    Patch(color=GRAY, label="Not quantum-safe")],
           loc="lower center", ncol=3, fontsize=8, bbox_to_anchor=(0.5, -0.02))
sp = ms_[2] / ms_[3]
lead = "SAQR matches classical ECDSA speed and is" if ms_[3] <= ms_[0] * 1.1 else "SAQR is"
fig.suptitle(f"{lead} {sp:.1f}× faster than a signed post-quantum handshake",
             x=0.01, ha="left", fontsize=10, color=INK)
fig.tight_layout(rect=(0, 0.07, 1, 1))
fig.savefig(f"{FIGDIR}/fig5_protocol_comparison.png", dpi=300, facecolor="white")
fig.savefig(f"{FIGDIR}/fig5_protocol_comparison.pdf", facecolor="white")
plt.close(fig)
print("Wrote fig5_protocol_comparison")
