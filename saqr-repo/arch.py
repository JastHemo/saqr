"""System-model figure for the paper (figures/fig0_system_model.png/.pdf)."""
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
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, EDGE, TINT, RED = "#1a1a1a", "#5c5c5c", "#8a8a8a", "#eef4fc", "#c23b3b"
plt.rcParams.update({"font.family": "DejaVu Sans"})

fig, ax = plt.subplots(figsize=(7.4, 4.4))
ax.set_xlim(0, 100); ax.set_ylim(0, 60); ax.axis("off")


def box(x, y, w, h, title, lines, edge=EDGE, fill="white", lw=1.2, ls="-"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2",
                                fc=fill, ec=edge, lw=lw, ls=ls))
    ax.text(x + w / 2, y + h - 2.6, title, ha="center", va="center", fontsize=8.6,
            fontweight="bold", color=INK)
    for i, t in enumerate(lines):
        ax.text(x + w / 2, y + h - 6.2 - 3.0 * i, t, ha="center", va="center", fontsize=6.8, color=MUTED)


def arrow(p, q, color=EDGE, ls="-", both=False, rad=0.0, lw=1.2):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="<|-|>" if both else "-|>", mutation_scale=9,
                                 color=color, lw=lw, ls=ls, connectionstyle=f"arc3,rad={rad}"))


def label(x, y, t, color=INK, size=7, ha="center", weight="normal"):
    ax.text(x, y, t, ha=ha, va="center", fontsize=size, color=color, fontweight=weight,
            bbox=dict(fc="white", ec="none", pad=0.6))


# Trust Anchor
box(38, 47, 24, 11, "Trust Anchor (TA)", ["signs credentials with ML-DSA-65", "offline, not on the handshake path"])

# Agents
box(2, 22, 24, 15, "Agent A (delegator)",
    ["Agent Card + Cred_A", "static ML-KEM-768 key pk_A", "ML-DSA-65 key (delegation)"], edge=BLUE, fill=TINT, lw=1.6)
box(38, 22, 24, 15, "Agent B (delegatee)",
    ["Agent Card + Cred_B", "/.well-known/agent.json", "static ML-KEM-768 key pk_B"], edge=BLUE, fill=TINT, lw=1.6)
box(77, 22, 21, 15, "Agent C", ["sub-delegatee", "verifies signed", "chain A → B → C"], edge=BLUE, fill=TINT, lw=1.6)

# Registration (dashed, from TA)
for x in (14, 50, 87.5):
    arrow((50, 46.6), (x, 37.6), ls=(0, (3, 2)))
label(17, 49.5, "① Registration (once)", MUTED, 6.8, weight="bold")
label(17, 46.8, "Cred_X = Sign_TA(ID, H(Card), pk, vk)", MUTED, 6.4)

# A <-> B
arrow((26.6, 33.5), (37.6, 33.5), color=MUTED)
label(32.1, 35.6, "② Discovery", INK, 6.8)
arrow((26.6, 29.5), (37.6, 29.5), color=BLUE, both=True, lw=1.8)
label(32.1, 31.4, "③ SAQR M1–M3", BLUE, 6.0, weight="bold")
arrow((26.6, 25.0), (37.6, 25.0), color=AQUA, lw=1.6)
label(32.1, 26.9, "④ Task + Tok", AQUA, 6.2, weight="bold")

# B -> C
arrow((62.6, 29.5), (76.6, 29.5), color=AQUA, lw=1.6)
label(69.6, 31.8, "⑤ Re-delegate", AQUA, 6.6, weight="bold")
label(69.6, 27.0, "signed chain,", MUTED, 6.2)
label(69.6, 24.8, "scope can only shrink", MUTED, 6.2)

# Adversary
box(30, 2, 40, 11, "Adversary", ["Dolev-Yao network control + future quantum computer",
                                  "spoof cards · replay · tamper · harvest-now-decrypt-later"],
    edge=RED, ls=(0, (4, 2)), lw=1.4)
arrow((42, 13.4), (32.1, 23.6), color=RED, ls=(0, (3, 2)), lw=1.1)
arrow((56, 13.4), (52, 21.6), color=RED, ls=(0, (3, 2)), lw=1.1)
label(63, 17.5, "serves B's genuine card", RED, 6.4)

fig.suptitle("System model: agents authenticate to each other through the TA-bound ML-KEM keys",
             x=0.01, ha="left", fontsize=9.6, color=INK)
fig.tight_layout()
fig.savefig(f"{FIGDIR}/fig0_system_model.png", dpi=300, facecolor="white")
fig.savefig(f"{FIGDIR}/fig0_system_model.pdf", facecolor="white")
print("Wrote fig0_system_model")
