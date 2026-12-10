"""
Run the whole practical part of SAQR on THIS machine and pack the results.

    python run_all.py

Steps: checks -> attack demo -> network demo -> benchmarks -> protocol comparison
-> scalability -> figures -> machine info -> one zip file to send back.
Takes about 5-10 minutes. Close heavy programs first so timings are clean.
"""
import datetime
import json
import os
import platform
import subprocess
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
OUT = "run_logs"
os.makedirs(OUT, exist_ok=True)


def say(msg):
    print(msg, flush=True)


# ------------------------------------------------------------- 0. checks
say("== 0. Checking the environment")
problems = []
if sys.version_info < (3, 10):
    problems.append(f"Python 3.10+ needed, found {platform.python_version()}")
try:
    import cryptography
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem  # noqa: F401
    say(f"   cryptography {cryptography.__version__}: ML-KEM and ML-DSA available")
except Exception as e:  # noqa: BLE001
    problems.append(f"cryptography with ML-KEM/ML-DSA missing ({e}). Run: pip install -U \"cryptography>=46\"")
try:
    import matplotlib  # noqa: F401
except Exception:
    problems.append("matplotlib missing. Run: pip install matplotlib")
if problems:
    for p in problems:
        say("   PROBLEM: " + p)
    sys.exit(1)

# ------------------------------------------------------------ 1. steps
STEPS = [
    ("1. Attack demo (9 attacks)", ["demo.py"], "demo_output.txt", 120),
    ("2. Network demo (HTTP agents + spoofing)", ["saqr_net.py", "demo"], "net_demo_output.txt", 180),
    ("3. Primitive benchmarks", ["bench.py"], "bench_output.txt", 600),
    ("4. Protocol comparison", ["compare.py"], "compare_output.txt", 600),
    ("5. Scalability (2-20 agents)", ["scale.py"], "scale_output.txt", 1200),
    ("6. Figures", ["charts.py"], "charts_output.txt", 300),
    ("7. System model figure", ["arch.py"], "arch_output.txt", 120),
    ("8. Protocol flow figure", ["flow.py"], "flow_output.txt", 120),
]
status = {}
for title, args, log, timeout in STEPS:
    say(f"== {title} ...")
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, *args], capture_output=True, text=True,
                           timeout=timeout, encoding="utf-8", errors="replace")
        ok = r.returncode == 0
        text = r.stdout + ("\n--- stderr ---\n" + r.stderr if r.stderr.strip() else "")
    except subprocess.TimeoutExpired:
        ok, text = False, f"TIMEOUT after {timeout} s"
    with open(os.path.join(OUT, log), "w", encoding="utf-8") as f:
        f.write(text)
    status[title] = {"ok": ok, "seconds": round(time.time() - t0, 1)}
    say(f"   {'OK' if ok else 'FAILED'} ({status[title]['seconds']} s)  -> {OUT}/{log}")
    if not ok:
        say("   last lines:\n   " + "\n   ".join(text.strip().splitlines()[-6:]))

# paper versions of every figure (no in-figure titles) -> figures_paper/
env = dict(os.environ, SAQR_PAPER="1")
for script in ("charts.py", "arch.py", "flow.py"):
    subprocess.run([sys.executable, script], env=env, capture_output=True, text=True)

# ------------------------------------------------------- 2. machine info
info = {
    "date": datetime.datetime.now().isoformat(timespec="seconds"),
    "os": platform.platform(),
    "machine": platform.machine(),
    "processor": platform.processor(),
    "cpu_cores_logical": os.cpu_count(),
    "python": platform.python_version(),
    "cryptography": cryptography.__version__,
    "matplotlib": matplotlib.__version__,
    "steps": status,
}
try:
    import psutil
    info["ram_gb"] = round(psutil.virtual_memory().total / 2**30, 1)
    info["cpu_cores_physical"] = psutil.cpu_count(logical=False)
    info["cpu_max_mhz"] = getattr(psutil.cpu_freq(), "max", None)
except Exception:
    info["ram_gb"] = "unknown (pip install psutil to record it)"
with open(os.path.join(OUT, "system_info.json"), "w") as f:
    json.dump(info, f, indent=2)

# ---------------------------------------------------------------- 3. zip
stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
name = f"saqr_results_{stamp}.zip"
with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED) as z:
    for f in ["results.csv", "compare_results.csv", "scale_results.csv", "scale_results.json"]:
        if os.path.exists(f):
            z.write(f)
    for folder in ["figures", "figures_paper", OUT]:
        if os.path.isdir(folder):
            for fn in sorted(os.listdir(folder)):
                z.write(os.path.join(folder, fn))
    for fn in sorted(os.listdir(".")):
        if fn.lower().startswith("avispa") and os.path.isfile(fn):
            z.write(fn)                     # AVISPA outputs you saved in this folder

say("\n== Summary")
for t, s in status.items():
    say(f"   {'OK    ' if s['ok'] else 'FAILED'} {t}")
say(f"\nSend this file back: {os.path.abspath(name)}")
if not all(s["ok"] for s in status.values()):
    say("Some steps failed. Send the zip anyway: the logs inside show why.")
