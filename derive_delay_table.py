"""
Derived table: strongest setting of each function that stays under a given
login-delay budget, interpolated from the measured server-cost curve.
Input : out/server_cost.csv
Output: out/server_delay_table.csv
"""
import csv, os
import numpy as np

OUT = r"E:\School\kdf-bench\out"
rows = list(csv.DictReader(open(os.path.join(OUT, "server_cost.csv"))))

by_fn = {}
for r in rows:
    by_fn.setdefault(r["function"], []).append((float(r["value"]), float(r["time_ms"])))

BUDGETS = [10, 50, 100, 250]

def mem_for(fn, value):
    if fn.startswith("scrypt"):
        return 128 * value * 8 / (1024 * 1024)      # 128*N*r bytes -> MiB (r=8)
    if fn.startswith("Argon2"):
        return value / 1024                          # KiB -> MiB
    if fn.startswith("bcrypt"):
        return 0.004
    return 0.02

out = []
for fn, pts in by_fn.items():
    pts.sort(key=lambda x: x[1])            # by time
    vals = np.array([p[0] for p in pts]); times = np.array([p[1] for p in pts])
    integer_param = fn.startswith("bcrypt")
    for b in BUDGETS:
        if b < times.min():
            setting, note = float("nan"), "below smallest measured setting"
        else:
            setting = float(np.interp(b, times, vals))
            note = "interpolated"
            if b > times.max():
                note = "extrapolated beyond measured range"
        if integer_param and setting == setting:   # report achievable integer cost
            measured_ok = [v for v, t in pts if t <= b]
            setting = max(measured_ok) if measured_ok else float("nan")
            note = "max integer cost measured <= budget"
        out.append({
            "function": fn, "budget_ms": b,
            "max_setting": "" if setting != setting else (int(setting) if setting >= 100 or integer_param else round(setting, 2)),
            "mem_mib_at_setting": "" if setting != setting else round(mem_for(fn, setting), 2),
            "note": note,
        })

path = os.path.join(OUT, "server_delay_table.csv")
with open(path, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["function", "budget_ms", "max_setting", "mem_mib_at_setting", "note"])
    w.writeheader(); w.writerows(out)

for r in out:
    print(f"{r['function']:<22} <= {r['budget_ms']:>3} ms -> setting {str(r['max_setting']):>10}  mem {str(r['mem_mib_at_setting']):>8} MiB  ({r['note']})")
print("\nwrote", path)
