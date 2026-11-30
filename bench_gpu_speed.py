"""
Attacker-side GPU throughput for CAP 5150 project (Task 1-2).
For each password-hashing setting, measures how many guesses/second the
RTX 5080 sustains against a hash made at that exact setting, using Hashcat.
Settings match bench_server_cost.py so the defender cost and attacker speed
share one x-axis.

Synthetic passwords only. Offline. No real user data.
"""
import os, re, base64, subprocess, hashlib, csv, sys, time
import bcrypt
from argon2.low_level import hash_secret, Type

HC_DIR = r"E:\School\hashcat-7.0.0"
HC     = os.path.join(HC_DIR, "hashcat.exe")
OUTDIR = r"E:\School\kdf-bench\out"
WORK   = r"E:\School\kdf-bench\gpuwork"
os.makedirs(OUTDIR, exist_ok=True)
os.makedirs(WORK, exist_ok=True)

PW   = b"Sx9!benchTargetPw"      # synthetic secret that the digit-mask attack never matches
SALT = os.urandom(16)
MASK = "?d?d?d?d?d?d?d?d?d?d"     # 10^10 candidates: never exhausts in the run window

UNIT = {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}

def parse_speed(text):
    best = 0.0
    for num, u in re.findall(r"Speed\.#\d+\.+:\s+([\d.]+)\s*([kMGT]?)H/s", text):
        best = max(best, float(num) * UNIT[u])
    return best

def run_hashcat(mode, hashline, timeout):
    hf = os.path.join(WORK, f"h_{mode}.txt")
    with open(hf, "w") as f:
        f.write(hashline + "\n")
    cmd = [HC, "-m", str(mode), "-a", "3", hf, MASK,
           "--runtime", "15", "--status", "--status-timer", "5",
           "--potfile-disable", "--force"]
    try:
        p = subprocess.run(cmd, cwd=HC_DIR, capture_output=True, text=True, timeout=timeout)
        out = p.stdout + "\n" + p.stderr
        sp = parse_speed(out)
        if sp > 0:
            return sp, "ok"
        err = next((ln.strip() for ln in out.splitlines()
                    if ln.strip() and not ln.startswith(("Session", "Status", "Hash.", "Time."))), "")
        return 0.0, ("no-speed: " + err)[:120]
    except subprocess.TimeoutExpired:
        return 0.0, "timeout"

def gen_pbkdf2(it):
    dk = hashlib.pbkdf2_hmac("sha256", PW, SALT, it, dklen=32)
    return f"sha256:{it}:{base64.b64encode(SALT).decode()}:{base64.b64encode(dk).decode()}"

def gen_bcrypt(cost):
    return bcrypt.hashpw(PW, bcrypt.gensalt(cost)).decode()

def gen_scrypt(N, r=8, p=1):
    need = 128 * N * r * p
    dk = hashlib.scrypt(PW, salt=SALT, n=N, r=r, p=p, maxmem=min(int(need*1.5), 2**32-1), dklen=32)
    return f"SCRYPT:{N}:{r}:{p}:{base64.b64encode(SALT).decode()}:{base64.b64encode(dk).decode()}"

def gen_argon2(m, t=1, p=1):
    return hash_secret(PW, SALT, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID).decode()

JOBS = []
for it in [100_000, 200_000, 400_000, 600_000, 1_000_000, 2_000_000, 4_000_000]:
    JOBS.append(("PBKDF2-HMAC-SHA256", "iterations", it, 10900, gen_pbkdf2(it), 180))
for cost in [8, 9, 10, 11, 12, 13, 14, 15]:
    JOBS.append(("bcrypt", "cost", cost, 3200, gen_bcrypt(cost), 180))
for logN in [14, 15, 16, 17, 18, 19, 20]:
    N = 1 << logN
    to = 180 if logN <= 17 else 300
    JOBS.append(("scrypt (r=8,p=1)", "N", N, 8900, gen_scrypt(N), to))
for logm in [16, 17, 18, 19, 20]:
    m = 1 << logm
    to = 180 if logm <= 18 else 300
    JOBS.append(("Argon2id (t=1,p=1)", "memory_KiB", m, 34000, gen_argon2(m), to))

csv_path = os.path.join(OUTDIR, "gpu_speed.csv")
with open(csv_path, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["function", "param", "value", "mode", "hps", "note"])
    fh.flush()
    for i, (fn, pname, val, mode, hashline, to) in enumerate(JOBS, 1):
        t0 = time.time()
        sp, note = run_hashcat(mode, hashline, to)
        w.writerow([fn, pname, val, mode, int(sp), note])
        fh.flush()
        print(f"[{i:>2}/{len(JOBS)}] {fn:<22} {pname}={val:<11} -> {sp:>14,.0f} H/s  ({note}, {time.time()-t0:.0f}s)",
              flush=True)

print("\nDONE. wrote", csv_path, flush=True)
