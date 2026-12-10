"""Protocol message-flow figure (Fig. 2): figures*/fig_protocol_flow.png/.pdf"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle

PAPER = bool(os.environ.get("SAQR_PAPER"))
FIGDIR = "figures_paper" if PAPER else "figures"
os.makedirs(FIGDIR, exist_ok=True)
plt.rcParams.update({"font.family": "DejaVu Sans"})
INK, MUTED, EDGE, TINT, BLUE, BAND = "#1a1a1a", "#5c5c5c", "#8a8a8a", "#e8f1fc", "#257de0", "#f4f4f2"

fig, ax = plt.subplots(figsize=(7.4, 6.0))
ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis("off")
TA, A, B = 13, 45, 80


def lane(x, name):
    ax.add_patch(FancyBboxPatch((x - 11, 93), 22, 5, boxstyle="round,pad=0.3,rounding_size=1",
                                fc="white", ec=EDGE, lw=1.1))
    ax.text(x, 95.5, name, ha="center", va="center", fontsize=8.5, fontweight="bold", color=INK)
    ax.plot([x, x], [3, 92.6], color=EDGE, lw=0.9, ls=(0, (3, 3)), zorder=1)


def band(y0, y1, title, sub):
    ax.add_patch(Rectangle((1, y0), 98, y1 - y0, fc=BAND, ec="none", zorder=0))
    ax.text(98, y1 - 2.2, title, ha="right", va="center", fontsize=7.6, fontweight="bold", color=INK)
    ax.text(98, y1 - 4.8, sub, ha="right", va="center", fontsize=6.8, color=MUTED)


def msg(x1, x2, y, lines, color=EDGE, mid=None):
    ax.add_patch(FancyArrowPatch((x1, y), (x2, y), arrowstyle="-|>", mutation_scale=9,
                                 color=color, lw=1.2, zorder=3))
    mid = (x1 + x2) / 2 if mid is None else mid
    for i, t in enumerate(lines):
        ax.text(mid, y + 1.6 + 2.9 * (len(lines) - 1 - i), t, ha="center", va="bottom",
                fontsize=6.9, color=INK if i == 0 else MUTED, zorder=4,
                bbox=dict(fc=BAND, ec="none", pad=0.2))


band(77, 91, "1  Registration", "offline, once")
band(65, 76, "2  Discovery", "verify, then cache")
band(23, 64, "3  Handshake", "3 messages, no signature")
band(4, 22, "4  Delegation", "per task")
lane(TA, "Trust Anchor (TA)")
lane(A, "Agent A (initiator)")
lane(B, "Agent B (responder)")

msg(TA, A, 85, ["Cred_A = Sign_TA(ID_A, h_A, pk_A, vk_A, exp)"])
msg(TA, B, 79.5, ["Cred_B = Sign_TA(ID_B, h_B,", "pk_B, vk_B, exp)"], mid=62.5)
msg(B, A, 69, ["Card_B + Cred_B (/.well-known/agent.json)", "A verifies Sign_TA and H(Card_B) = h_B once"])
msg(A, B, 54, ["M1: Cred_A | epk | X_A | ct_B | N_A | TS_A", "(ss_B, ct_B) = Encaps(pk_B)"], BLUE)
msg(B, A, 42, ["M2: ct_e | ct_A | X_B | N_B | MAC_B", "Encaps(epk), Encaps(pk_A), MAC under K_mac"], BLUE)
msg(A, B, 33, ["M3: MAC_A  (key confirmation)"], BLUE)
ax.add_patch(FancyBboxPatch((30, 25), 63, 4.6, boxstyle="round,pad=0.3,rounding_size=1",
                            fc=TINT, ec=BLUE, lw=1.6, zorder=3))
ax.text(61.5, 27.3, "K_mac | SK = KDF(ss_e, ss_x, ss_A, ss_B; N_A|N_B; IDs, h_A, h_B, tr)",
        ha="center", va="center", fontsize=6.9, fontweight="bold", color=INK, zorder=4)
msg(A, B, 12, ["Task | Tok,  Tok = tid, H(body), h_A, h_B, scope, exp, ctr",
               "AEAD under SK_enc, MAC under SK_auth"], "#00b894")
ax.text(62.5, 6.8, "B → C: B signs Tok_BC with H(D_A);\nscope can only shrink",
        ha="center", va="center", fontsize=6.6, color=MUTED, zorder=4, linespacing=1.4)

if not PAPER:
    fig.suptitle("SAQR authenticates agents with three KEM messages and no handshake signature",
                 x=0.01, ha="left", fontsize=10, color=INK)
fig.tight_layout()
fig.savefig(f"{FIGDIR}/fig_protocol_flow.png", dpi=300, facecolor="white")
fig.savefig(f"{FIGDIR}/fig_protocol_flow.pdf", facecolor="white")
print("Wrote fig_protocol_flow")
