# SAQR

**Post-quantum authentication that binds Agent Cards to delegated tasks between AI agents**

Reference implementation, attack tests, benchmarks and AVISPA model for the SAQR paper.

SAQR binds each A2A Agent Card fingerprint to the agent's ML-KEM-768 key in a Trust Anchor credential signed with ML-DSA-65, then authenticates agents through key encapsulation, so the three-message handshake carries **no digital signature**. A hybrid ML-KEM-768 + X25519 ephemeral share gives forward secrecy, and every delegated task carries a token bound to its content, both parties, its scope and a counter.

> Research prototype. Not intended for production use.

## Requirements

- Python 3.11 or later
- `cryptography` 46 or later (ML-KEM and ML-DSA support)

```bash
pip install -r requirements.txt
```

## Quick start

Run every experiment and collect the results in one archive:

```bash
python run_all.py
```

Or run each step on its own:

```bash
python demo.py            # honest run + 9 attacks, all must be rejected
python saqr_net.py demo   # TA and agents as separate HTTP servers + network spoofing test
python bench.py           # primitive costs, handshake time, message sizes -> results.csv
python compare.py         # SAQR vs 3 baseline handshakes -> compare_results.csv
python scale.py           # fan-out and concurrency with 2-20 agents -> scale_results.csv
python charts.py          # figures -> figures/
```

## Repository layout

| File | Purpose |
|---|---|
| `saqr.py` | Core protocol: Trust Anchor, credentials, agents, handshake (M1-M3), sessions, task tokens, delegation chains |
| `saqr_net.py` | Networked version: TA as an HTTP service, each agent as an A2A-style HTTP server |
| `demo.py` | Honest run and nine executable attacks |
| `bench.py` | Primitive and handshake benchmarks, message sizes |
| `baselines.py` | SIGMA-style baselines: X25519+ECDSA, X25519+RSA-2048, ML-KEM+ML-DSA |
| `compare.py` | Protocol-level comparison |
| `scale.py` | Fan-out and concurrency experiments |
| `charts.py`, `arch.py`, `flow.py` | Figures |
| `run_all.py` | Runs everything and packs results with system information |
| `saqr.hlpsl` | AVISPA (HLPSL) model of the handshake |
| `results/` | Raw results of the desktop run behind Table 5 of the paper, with logs and system information |
| `figures/` | Figures drawn from that run (PNG and PDF), and the AVISPA output |
| `extra/` | Tamarin models, network comparison, scalability repeats, and registration and revocation tests (see its README) |

## Results of the desktop run

Intel Core i5-14400, 32 GB RAM, Windows 11, Python 3.12.4, cryptography 50.0.2.

| Protocol | Quantum-safe | Signatures | Computation (ms) | Bytes |
|---|---|---|---|---|
| X25519 + ECDSA P-256 | No | 2 | 0.31 ± 0.04 | 382 |
| X25519 + RSA-2048 | No | 2 | 1.09 ± 0.12 | 752 |
| ML-KEM-768 + ML-DSA-65 | Yes | 2 | 1.82 ± 0.68 | 9,066 |
| **SAQR** | **Yes** | **0** | **0.58 ± 0.04** | **4,696** |

The paper reports a later comparison of 30 separate runs (Table 6), so its times differ slightly from these.

- All nine attacks and the network spoofing test are rejected (`results/run_logs/demo_output.txt`).
- AVISPA: OFMC and CL-AtSe both report **SAFE** (`figures/avispa_ofmc.png`, `figures/avispa_clatse.png`).

## AVISPA

Open `saqr.hlpsl` in SPAN 1.6 and run the OFMC and CL-AtSe back-ends.

## Citation

If you use this code, please cite:

```
M. A. Rashid, "SAQR: Reference implementation, attack tests, benchmarks and AVISPA model"
[software], GitHub, 2026. https://github.com/JastHemo/saqr
```

## License

MIT License. See `LICENSE`.
