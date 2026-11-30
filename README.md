# KDF GPU Benchmark

Code and data for the project "Comparing PBKDF2, bcrypt, scrypt, and Argon2id Against GPU Password Cracking". Two things are measured on one machine at matching settings:

- Server cost: how long one hash takes on the CPU, in milliseconds.
- Attacker speed: how many guesses per second Hashcat sustains on an RTX 5080 against a hash made at that setting.

All passwords are synthetic and everything ran offline. No real user data was used.

## Test machine

- CPU: Intel Core Ultra 9 285, 32 GB RAM
- GPU: NVIDIA GeForce RTX 5080, 16 GB, driver 610.60 (about 4075 MB can be allocated in one block)
- Windows 11
- Python 3.13.14, OpenSSL 3.0.21 for hashlib scrypt and PBKDF2, argon2-cffi 25.1.0, bcrypt 5.0.0, numpy
- Hashcat 7.0.0 on the OpenCL backend, since the CUDA Toolkit isn't installed

## Scripts

Run them in this order:

1. `bench_server_cost.py` times one hash at each setting and writes `out/server_cost.csv`.
2. `bench_gpu_speed.py` runs Hashcat against a test hash at each setting and writes `out/gpu_speed.csv`.
3. `derive_delay_table.py` writes `out/server_delay_table.csv`, the strongest setting each function can use under a 10, 50, 100 or 250 ms login delay.
4. `finalize_dataset.py` fills in the attacker rows that couldn't be measured and writes `out/gpu_speed_final.csv` and `out/comparison_equal_delay.csv`.

The paths at the top of each script (`OUT`, `HC_DIR`, `WORK`) point to the original machine, so change them before running. Hashcat mode 8900 (scrypt) hung the display driver on the test machine because the RTX 5080 also drives the screen. `bench_gpu_speed.py` still has the scrypt jobs, so remove them or run on a GPU that isn't driving a display.

## Data files

- `out/server_cost.csv`: measured. Median time of one hash at each setting, plus its memory.
- `out/gpu_speed.csv`: the raw attacker run. Rows with `0` are runs that failed (see below).
- `out/gpu_speed_final.csv`: the full attacker table. Each row is tagged `measured`, `derived` or `estimated` with its basis.
- `out/server_delay_table.csv`: the strongest setting under each login delay.
- `out/comparison_equal_delay.csv`: the main result. The setting each function reaches at each login delay and the attacker's guesses per second against it. Lower is stronger.
- `out/gpu_run.log`: console output of the attacker run.
- `out/fig_money.png`: attacker guesses per second against server time per hash, from `server_cost.csv` and `gpu_speed_final.csv`.

## How each attacker number was produced

- Measured: Hashcat on the RTX 5080 against a hash made at that setting. This covers bcrypt (all 8 cost values), Argon2id (all 5 memory sizes) and PBKDF2 from 100k to 600k iterations, 17 of the 27 points.
- Derived: PBKDF2 at 1M, 2M and 4M iterations. Hashcat mode 10900 rejects iteration counts of 1,000,000 or more, so these couldn't be run. PBKDF2 throughput is constant at 5.202e9 inner iterations per second (iterations times H/s is flat across the four measured points), so H/s = 5.202e9 / iterations.
- Estimated: scrypt (all 7 points). Every scrypt run hung the display driver, so scrypt is estimated from the measured Argon2id curve on the same card, since both are memory bound:
  - At 64 MiB or less, attacker speed scales with 1/memory, anchored to the measured Argon2id 64 MiB point (2,867 H/s).
  - Above 64 MiB, it follows the measured Argon2id rate at the same memory, which already shows the drop past about 128 MiB.

### Limits of the scrypt estimate

- It's likely a lower bound on attacker speed. scrypt is generally more GPU friendly than Argon2id, so a real attacker probably does at least this well and maybe 2 to 3 times better. scrypt's real protection is likely no better than these numbers show.
- The scrypt points come from the Argon2id curve, so a gap between the two at the same login delay mostly comes from their different time per MiB on this CPU. It doesn't show how much better Argon2id resists a GPU.
- Treat the scrypt points as rough, within about 2 to 3 times.

## Main result

Attacker guesses per second at the same login delay (lower is stronger):

| Delay | PBKDF2 | bcrypt | scrypt (est.) | Argon2id |
|------:|-------:|-------:|--------------:|---------:|
| 50 ms  | 33,170 | 2,045 | 8,732 | 2,332 |
| 100 ms | 16,644 |   990 | 4,431 |   669 |
| 250 ms |  6,763 |   498 | 1,169 |    68 |

- At 100 and 250 ms Argon2id leaves the attacker the fewest guesses per second, then bcrypt, then scrypt, with PBKDF2 far behind. At 50 ms bcrypt is slightly ahead of Argon2id.
- bcrypt beats scrypt at every delay. On this CPU scrypt takes more time per MiB, so at 100 ms it only reaches about 41 MiB while Argon2id reaches about 135 MiB.
- The 10 ms delay is below the cheapest setting tested for every function (11 to 44 ms on this CPU), so the 10 ms rows in `comparison_equal_delay.csv` are extrapolated and less reliable.
- Everything comes from one machine and one GPU. The server timings use single thread OpenSSL and argon2-cffi on this CPU, and a tuned server build could differ.
