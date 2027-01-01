# Additional models and experiments

| Folder | Contents | In the paper |
|---|---|---|
| `tamarin/` | Tamarin models of the handshake with one protected task, and of a two-hop delegation chain | Section 5.1, Table 3 (Files S1, S2) |
| `network/` | Comparison with mutual TLS 1.3 and KEMTLS over emulated links, relay and expiry tests, raw results | Section 6.4, Table 7, Fig. 3 (File S3) |
| `trust_and_scale/` | Checked registration, revocation list and their tests; 30 repeats of the scalability experiments | Sections 6.5 and 6.7, Figs. 4 and 5 (File S5) |

Not in this folder, but in the supplementary material of the paper: the compiled KEMTLS reference
programs and the kit for two machines (File S3), and the 30 runs behind Table 6 (File S4).

```bash
tamarin-prover --prove tamarin/saqr_handshake.spthy
cd trust_and_scale && python test_trust.py
cd trust_and_scale && python scale30.py 30 out.json
```

The Python code needs Python 3.12 or later and `cryptography` 50. The network comparison needs
Linux with root rights and OpenSSL 3.5 or later; `mkpki.sh` creates its test certificates.
