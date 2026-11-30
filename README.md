# KDF GPU Benchmark

Code and data for the project "Comparing PBKDF2, bcrypt, scrypt, and Argon2id Against GPU Password Cracking". The experiment compares the time for one CPU hash with the GPU guess rate at the same setting. All passwords are synthetic and everything ran offline.

## Final report results

For each hashing budget, the report selects the largest tested work parameter that fits the budget on the CPU. Lower GPU rates mean fewer guesses per second against one hash. The fastest CPU setting took 10.85 ms, so none qualified at 10 ms.

| CPU budget | PBKDF2 (H/s) | bcrypt (H/s) | scrypt (H/s) | Argon2id (H/s) |
|-----------:|-------------:|-------------:|:-------------|---------------:|
| 50 ms | 51,954 | 2,045 | Unavailable | 2,867 |
| 100 ms | 25,785 | 990 | Unavailable | 784 |
| 250 ms | 8,807 | 498 | Unavailable | 91 |

Bcrypt had the lowest recorded GPU rate at 50 ms. Argon2id had the lowest at 100 and 250 ms. Scrypt had CPU timings but no valid GPU readings. The table covers one machine and the settings tested on it. [Full settings and CPU times](analysis/results/budget_comparison_tested.csv)

## Reproduce the final tables and figures

Run these commands from the repository root. The analysis reads the saved CSV files and uses Matplotlib to draw the figures. It runs without Hashcat or a GPU.

```text
python -m pip install -r analysis/requirements.txt
python analysis/analyze.py
```

- [Results](analysis/results/) include the joined observations, budget selections, coverage counts, and the conditional cost of one million guesses at an assumed $1 per GPU hour.
- [Figures](analysis/figures/) include the pipeline diagram and two plots. [LaTeX tables](analysis/tables/) contain the values used in the paper.
- [Input hashes](analysis/results/source_sha256.json) cover the four original scripts and seven files in `out/`. Text files use LF line endings for the SHA-256 calculation so the digests also match GitHub downloads. The PNG is hashed byte for byte.

## Test machine

- CPU: Intel Core Ultra 9 285, 32 GB RAM
- GPU: NVIDIA GeForce RTX 5080, 16 GB, driver 610.60 (about 4075 MB can be allocated in one block)
- Windows 11
- Python 3.13.14, OpenSSL 3.0.21 for hashlib scrypt and PBKDF2, argon2-cffi 25.1.0, bcrypt 5.0.0, numpy
- Hashcat 7.0.0 on the OpenCL backend

## Original scripts and data

1. `bench_server_cost.py` recorded 27 CPU medians in `out/server_cost.csv`. It timed a batch of calls at each setting. Bcrypt generated a fresh salt inside each timed call. The scrypt and Argon2id memory entries describe configured working memory. The small PBKDF2 and bcrypt memory entries are constants.
2. `bench_gpu_speed.py` wrote `out/gpu_speed.csv` and `out/gpu_run.log`. The parser kept the **highest reported status speed** from each short run. It recorded 17 positive rates and used zero for the 10 runs that produced no usable speed. The processed data leaves those rates blank.
3. `derive_delay_table.py` produced the preliminary settings in `out/server_delay_table.csv`.
4. `finalize_dataset.py` combined measured and modeled rates in `out/gpu_speed_final.csv` and `out/comparison_equal_delay.csv`. The milestone figure is `out/fig_money.png`.

The original benchmark scripts contain paths for the test machine. **Do not rerun scrypt in Hashcat on the original PC.** Scrypt testing froze the machine, and the historical GPU script includes those jobs. The saved log gives only a short label for each failure.

## Reading the milestone estimates

The milestone table used interpolation. Its 50 ms row gives 2,045 H/s for bcrypt and 2,332 H/s for Argon2id. The final table uses the recorded Argon2id value of 2,867 H/s at 64 MiB and 44.29 ms. Bcrypt leads under both comparisons. [Milestone table](out/comparison_equal_delay.csv)

For PBKDF2, the four observed products of iterations and H/s average 5,202,150,000. The old script divided that average by the larger iteration counts to estimate the missing rates. The six-digit iteration field in the tested Hashcat module prevented a direct measurement at one million iterations and above. [PBKDF2 extrapolations](analysis/results/pbkdf2_modeled_tail.csv) · [Hashcat module 10900](https://github.com/hashcat/hashcat/blob/v7.0.0/src/modules/module_10900.c)

For scrypt, the old estimates borrowed the Argon2id rate at comparable memory. All seven scrypt GPU observations are missing, so the accuracy of that estimate and the GPU ranking of scrypt remain unknown. The old interpolation also gave settings such as `N = 42,408` at 100 ms. Scrypt requires a power of two. The tested setting under that budget was `N = 32,768` at 77.10 ms. [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914)
