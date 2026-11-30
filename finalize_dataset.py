"""
Consolidate the KDF benchmark into a finished dataset for the Task 1-2 writeup.
Inputs : out/server_cost.csv (measured), out/gpu_speed.csv (measured + failures)
Outputs: out/gpu_speed_final.csv, out/comparison_equal_delay.csv, out/README.md

Honesty rule: every attacker-speed row is tagged
  measured  - Hashcat on the RTX 5080 at that exact setting
  derived   - exact arithmetic from measured PBKDF2 throughput (Hashcat caps iterations)
  estimated - scrypt could not be measured (it hung the display GPU); anchored to the
              measured Argon2id memory-hard curve on the same card
"""
import csv, os, statistics
import numpy as np

OUT = r"E:\School\kdf-bench\out"

# ---------- load measured ----------
server = list(csv.DictReader(open(os.path.join(OUT, "server_cost.csv"))))
gpu    = list(csv.DictReader(open(os.path.join(OUT, "gpu_speed.csv"))))

def meas_gpu(fn):
    return [(float(r["value"]), float(r["hps"])) for r in gpu
            if r["function"] == fn and float(r["hps"]) > 0]

# ---------- PBKDF2 throughput constant (for the 3 capped points) ----------
pb = meas_gpu("PBKDF2-HMAC-SHA256")
pb_const = statistics.mean(v * h for v, h in pb)          # iterations * H/s = inner iters / sec
# ---------- Argon2id anchor for scrypt (equal memory on same GPU) ----------
# memory footprint: scrypt N -> 128*8*N bytes ; argon2 -> memory_KiB*1024 bytes
arg = [(int(r["value"]) / 1024.0, float(r["hps"]))        # (MiB, H/s)
       for r in gpu if r["function"].startswith("Argon2") and float(r["hps"]) > 0]
arg_mib = np.array([m for m, _ in arg]); arg_hps = np.array([h for _, h in arg])

def loglog_extrap(xq, xs, ys):
    xs = np.asarray(xs, float); ys = np.asarray(ys, float)
    o = np.argsort(xs); lx = np.log10(xs[o]); ly = np.log10(ys[o]); q = np.log10(xq)
    if q <= lx[0]:
        s = (ly[1]-ly[0])/(lx[1]-lx[0]); return 10**(ly[0]+s*(q-lx[0]))
    if q >= lx[-1]:
        s = (ly[-1]-ly[-2])/(lx[-1]-lx[-2]); return 10**(ly[-1]+s*(q-lx[-1]))
    return 10**np.interp(q, lx, ly)

_ai = int(np.argmin(arg_mib))                     # smallest measured memory-hard point (64 MiB)
ANCHOR_MIB, ANCHOR_HPS = float(arg_mib[_ai]), float(arg_hps[_ai])
def scrypt_est(N):
    mib = 128*8*N/(1024*1024)
    if mib <= ANCHOR_MIB:
        return ANCHOR_HPS * (ANCHOR_MIB / mib)    # bandwidth-bound regime: attacker speed ~ 1/memory
    return loglog_extrap(mib, arg_mib, arg_hps)   # above anchor: follow measured Argon2id decay (incl. cliff)

# ---------- build final gpu table ----------
final = []
for r in gpu:
    fn, val, hps = r["function"], float(r["value"]), float(r["hps"])
    if hps > 0:
        final.append({**r, "hps": int(hps), "source": "measured",
                      "basis": "Hashcat on RTX 5080 at this exact setting"})
    elif fn.startswith("PBKDF2"):
        est = pb_const / val
        final.append({**r, "hps": int(round(est)), "source": "derived",
                      "basis": f"PBKDF2 throughput {pb_const:.3e} inner-iters/s (measured) / iterations; "
                               f"Hashcat mode 10900 rejects iterations >= 1,000,000"})
    elif fn.startswith("scrypt"):
        est = scrypt_est(val)
        final.append({**r, "hps": int(round(est)), "source": "estimated",
                      "basis": "scrypt not measurable (hung display driver). <=64 MiB: 1/memory from the "
                               "measured Argon2id 64 MiB point; >64 MiB: measured Argon2id curve at equal "
                               "memory on same GPU. Likely a LOWER bound on attacker speed (scrypt is "
                               "generally more GPU-friendly than Argon2id); uncertainty ~2-3x"})
    else:
        final.append({**r, "hps": int(hps), "source": "failed", "basis": "no measurement"})

fpath = os.path.join(OUT, "gpu_speed_final.csv")
with open(fpath, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["function","param","value","mode","hps","source","basis"])
    w.writeheader()
    for r in final:
        w.writerow({k: r.get(k, "") for k in w.fieldnames})

# ---------- equal-login-delay comparison ----------
def server_pts(fn):
    return [(float(r["value"]), float(r["time_ms"])) for r in server if r["function"] == fn]
def gpu_pts(fn):
    return [(float(r["value"]), float(r["hps"])) for r in final if r["function"] == fn]

FUNCS = ["PBKDF2-HMAC-SHA256", "bcrypt", "scrypt (r=8,p=1)", "Argon2id (t=1,p=1)"]
BUDGETS = [10, 50, 100, 250]

def mem_mib(fn, v):
    if fn.startswith("scrypt"):  return 128*8*v/(1024*1024)
    if fn.startswith("Argon2"):  return v/1024
    return 0.0

def src_for(fn, setting):
    if fn.startswith("scrypt"):  return "estimated"
    if fn.startswith("PBKDF2"):  return "measured" if setting <= 600000 else "derived"
    return "measured"   # bcrypt handled separately; Argon2id all measured

comp = []
for fn in FUNCS:
    sp = server_pts(fn); gp = gpu_pts(fn)
    sv = np.array([p[0] for p in sp]); st = np.array([p[1] for p in sp])
    integer_param = fn.startswith("bcrypt")
    for b in BUDGETS:
        flag = "measured-range"
        if integer_param:
            ok = [(v, t) for v, t in sp if t <= b]
            if ok:
                setting = max(ok)[0]
            else:
                setting = min(sv); flag = "below-tested-range (weakest tested exceeds budget)"
            hps = next(h for v, h in gp if v == setting)
            src = next(r["source"] for r in final if r["function"] == fn and float(r["value"]) == setting)
        else:
            if b < st.min() or b > st.max():
                flag = "extrapolated-below-range" if b < st.min() else "extrapolated-above-range"
            setting = loglog_extrap(b, st, sv)          # param that costs ~b ms on the server
            hps = loglog_extrap(setting, [p[0] for p in gp], [p[1] for p in gp])
            src = src_for(fn, setting)
        comp.append({
            "function": fn, "login_delay_ms": b,
            "setting": round(setting) if setting >= 100 else round(setting, 2),
            "mem_mib": round(mem_mib(fn, setting), 1),
            "attacker_hps": int(round(hps)),
            "attacker_source": src, "note": flag,
        })

cpath = os.path.join(OUT, "comparison_equal_delay.csv")
with open(cpath, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["function","login_delay_ms","setting","mem_mib",
                                       "attacker_hps","attacker_source","note"])
    w.writeheader(); w.writerows(comp)

print("PBKDF2 measured throughput constant: %.4e inner-iterations/sec" % pb_const)
print("wrote", fpath)
print("wrote", cpath)
print("\n== attacker guesses/sec at equal login delay (lower = stronger) ==")
for b in BUDGETS:
    print(f"\n-- {b} ms --")
    for r in [c for c in comp if c["login_delay_ms"] == b]:
        print(f"  {r['function']:<22} setting={str(r['setting']):>10}  mem={r['mem_mib']:>6} MiB  "
              f"attacker={r['attacker_hps']:>10,} H/s  [{r['attacker_source']}, {r['note']}]")
