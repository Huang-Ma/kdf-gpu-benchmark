"""
Server-side cost benchmark for CAP 5150 project (Task 1-2).
Measures how long ONE hash takes for each password-hashing function at a
range of security settings, on this machine. This sets the defender's
ceiling: the strongest setting usable under a given login delay.

Synthetic password only. No network, no real user data.
"""
import hashlib, time, statistics, csv, os
import bcrypt
from argon2.low_level import hash_secret_raw, Type

OUT = r"E:\School\kdf-bench\out"
os.makedirs(OUT, exist_ok=True)

PW   = b"correct horse battery staple!"   # synthetic test secret
SALT = b"\x00" * 16

def runs_for(ms):
    if ms < 2:    return 200
    if ms < 10:   return 60
    if ms < 50:   return 25
    if ms < 200:  return 9
    if ms < 600:  return 5
    return 3

def measure(fn):
    # probe once to pick a sensible repeat count
    t0 = time.perf_counter(); fn(); probe = (time.perf_counter() - t0) * 1000.0
    n = runs_for(probe)
    fn()  # warmup
    xs = []
    for _ in range(n):
        t0 = time.perf_counter(); fn(); xs.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(xs), n

rows = []

print("== PBKDF2-HMAC-SHA256 ==")
for it in [100_000, 200_000, 400_000, 600_000, 1_000_000, 2_000_000, 4_000_000]:
    f = lambda it=it: hashlib.pbkdf2_hmac('sha256', PW, SALT, it, dklen=32)
    ms, n = measure(f)
    rows.append(('PBKDF2-HMAC-SHA256', 'iterations', it, round(ms, 4), 0.02))
    print(f"  iter={it:>9}  {ms:8.2f} ms  (n={n})")

print("== bcrypt ==")
for cost in [8, 9, 10, 11, 12, 13, 14, 15]:
    f = lambda cost=cost: bcrypt.hashpw(PW, bcrypt.gensalt(cost))
    ms, n = measure(f)
    rows.append(('bcrypt', 'cost', cost, round(ms, 4), 0.004))
    print(f"  cost={cost:>2}  {ms:8.2f} ms  (n={n})")

print("== scrypt (r=8, p=1) ==")
for logN in [14, 15, 16, 17, 18, 19, 20]:
    N, r, p = 1 << logN, 8, 1
    need = 128 * N * r * p
    maxmem = min(int(need * 1.5), 2**32 - 1)
    f = lambda N=N, r=r, p=p, mm=maxmem: hashlib.scrypt(PW, salt=SALT, n=N, r=r, p=p, maxmem=mm, dklen=32)
    ms, n = measure(f)
    mem = 128 * N * r / (1024 * 1024)
    rows.append(('scrypt (r=8,p=1)', 'N', N, round(ms, 4), round(mem, 3)))
    print(f"  N=2^{logN} ({mem:7.1f} MiB)  {ms:8.2f} ms  (n={n})")

print("== Argon2id (t=1, p=1) ==")
for logm in [16, 17, 18, 19, 20]:
    m, t, p = 1 << logm, 1, 1
    f = lambda m=m, t=t, p=p: hash_secret_raw(PW, SALT, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID)
    ms, n = measure(f)
    mem = m / 1024
    rows.append(('Argon2id (t=1,p=1)', 'memory_KiB', m, round(ms, 4), round(mem, 3)))
    print(f"  m=2^{logm} KiB ({mem:7.1f} MiB)  {ms:8.2f} ms  (n={n})")

path = os.path.join(OUT, 'server_cost.csv')
with open(path, 'w', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['function', 'param', 'value', 'time_ms', 'mem_mib'])
    w.writerows(rows)
print("\nwrote", path)
