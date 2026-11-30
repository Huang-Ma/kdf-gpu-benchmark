"""Rebuild the final report analysis without running any password benchmarks.

Usage: python analysis/analyze.py
Original measurements remain in out. Zero GPU speeds are
failed observations, never measured resistance. Outputs use tested settings.
"""
from pathlib import Path
import csv
import hashlib
import json
import math
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, Rectangle

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "analysis"
RAW = ROOT / "out"
OUT = ART / "results"
IMG = ART / "figures"
TAB = ART / "tables"
for folder in (OUT, IMG, TAB):
    folder.mkdir(parents=True, exist_ok=True)

NAMES = ["PBKDF2-HMAC-SHA256", "bcrypt", "scrypt (r=8,p=1)", "Argon2id (t=1,p=1)"]
SHORT = dict(zip(NAMES, ["PBKDF2", "bcrypt", "scrypt", "Argon2id"]))
COLORS = ["#0072B2", "#D55E00", "#009E73", "#7A5195"]
MARKERS = ["o", "s", "^", "D"]


def read_csv(name):
    with (RAW / name).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def key(row):
    return row["function"], row["param"], int(row["value"])


def write_csv(name, fields, rows):
    with (OUT / name).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


server = read_csv("server_cost.csv")
gpu = read_csv("gpu_speed.csv")
assert len({key(r) for r in server}) == len(server), "Duplicate server keys"
assert len({key(r) for r in gpu}) == len(gpu), "Duplicate GPU keys"
assert {key(r) for r in server} == {key(r) for r in gpu}, "Parameter grids differ"
gmap = {key(r): r for r in gpu}
joined = []
for s in server:
    g = gmap[key(s)]
    fn, param, value = key(s)
    ms, hps = float(s["time_ms"]), float(g["hps"])
    assert ms > 0 and hps >= 0
    if fn.startswith("scrypt"):
        assert value > 1 and value & (value - 1) == 0
    mem = float(s["mem_mib"]) if fn.startswith(("scrypt", "Argon2")) else ""
    joined.append(dict(function=fn, param=param, value=value, server_ms=ms,
                       configured_memory_mib=mem, gpu_hps=hps if hps > 0 else "",
                       gpu_status="recorded" if hps > 0 else "unavailable",
                       gpu_summary="maximum reported status speed" if hps > 0 else g["note"]))
write_csv("joined_observations.csv", list(joined[0]), joined)

selected = []
for budget in (10, 50, 100, 250):
    for fn in NAMES:
        candidates = [r for r in joined if r["function"] == fn and r["server_ms"] <= budget]
        row = dict(function=fn, budget_ms=budget, param="", value="", server_ms="",
                   configured_memory_mib="", gpu_hps="", status="no tested setting within budget")
        if candidates:
            point = max(candidates, key=lambda r: r["value"])
            row.update({k: point[k] for k in ("param", "value", "server_ms", "configured_memory_mib", "gpu_hps")})
            row["status"] = "tested pair" if point["gpu_hps"] != "" else "GPU observation unavailable"
        selected.append(row)
assert all(r["value"] == "" for r in selected if r["budget_ms"] == 10)
assert all(r["server_ms"] <= r["budget_ms"] for r in selected if r["server_ms"] != "")
write_csv("budget_comparison_tested.csv", list(selected[0]), selected)

coverage = []
for fn in NAMES:
    rows = [r for r in joined if r["function"] == fn]
    coverage.append(dict(function=fn, cpu_points=len(rows), gpu_recorded=sum(r["gpu_hps"] != "" for r in rows),
                         gpu_unavailable=sum(r["gpu_hps"] == "" for r in rows)))
write_csv("coverage.csv", list(coverage[0]), coverage)

work = []
for r in selected:
    if r["budget_ms"] not in (100, 250) or r["gpu_hps"] == "":
        continue
    seconds = 1_000_000 / r["gpu_hps"]
    work.append(dict(function=r["function"], budget_ms=r["budget_ms"], guesses=1_000_000,
                     gpu_hps=r["gpu_hps"], seconds=seconds, gpu_hours=seconds/3600,
                     assumed_usd_per_gpu_hour=1.0, conditional_usd=seconds/3600,
                     status="conditional arithmetic, not a password recovery observation"))
write_csv("conditional_work.csv", list(work[0]), work)

pb = [r for r in joined if r["function"].startswith("PBKDF2") and r["gpu_hps"] != ""]
products = [r["value"] * r["gpu_hps"] for r in pb]
constant = statistics.mean(products)
legacy = read_csv("comparison_equal_delay.csv")
invalid_scrypt = [int(float(r["setting"])) for r in legacy if r["function"].startswith("scrypt")
                  and (int(float(r["setting"])) & (int(float(r["setting"]))-1)) != 0]
modeled = [dict(iterations=v, predicted_hps=constant/v, classification="inverse-work model extrapolation")
           for v in (1_000_000, 2_000_000, 4_000_000)]
write_csv("pbkdf2_modeled_tail.csv", list(modeled[0]), modeled)
rates = {(r['function'], r['budget_ms']):r['gpu_hps'] for r in selected if r['gpu_hps'] != ''}
summary = dict(cpu_points=len(server), gpu_recorded=sum(r["gpu_hps"] != "" for r in joined),
               gpu_unavailable=sum(r["gpu_hps"] == "" for r in joined),
               pbkdf2_iteration_rate_mean=constant,
               pbkdf2_iteration_rate_range=[min(products), max(products)],
               pbkdf2_iteration_rate_spread_percent=100*(max(products)-min(products))/constant,
               invalid_scrypt_settings_in_legacy_comparison=invalid_scrypt,
               pbkdf2_vs_argon2_rate_ratio_100ms=rates[NAMES[0],100]/rates[NAMES[3],100],
               pbkdf2_vs_argon2_rate_ratio_250ms=rates[NAMES[0],250]/rates[NAMES[3],250],
               bcrypt_vs_argon2_rate_ratio_250ms=rates[NAMES[1],250]/rates[NAMES[3],250],
               notes=["Memory columns for scrypt/Argon2id are configured or calculated working memory, not observed peak RSS.",
                      "Original PBKDF2 and bcrypt memory constants are omitted from the processed memory column.",
                      "No new GPU or CPU benchmarks were run by this analysis.",
                      "Scrypt GPU results remain unavailable. The inherited cross-algorithm estimates do not establish bounds."])
(OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
# Hash text with Git's LF line endings so a ZIP download and a Windows checkout agree.
source_names = (
    "bench_gpu_speed.py", "bench_server_cost.py", "derive_delay_table.py", "finalize_dataset.py",
    "out/comparison_equal_delay.csv", "out/fig_money.png", "out/gpu_run.log", "out/gpu_speed.csv",
    "out/gpu_speed_final.csv", "out/server_cost.csv", "out/server_delay_table.csv",
)
manifest = {}
for name in source_names:
    path = ROOT / name
    contents = path.read_bytes()
    if path.suffix in {".csv", ".py", ".log"}:
        contents = contents.replace(b"\r\n", b"\n")
    manifest[name] = hashlib.sha256(contents).hexdigest()
(OUT / "source_sha256.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")


def setting_text(r):
    if r["function"].startswith("PBKDF2"):
        return f"{r['value']//1000}k iterations"
    if r["function"] == "bcrypt":
        return f"Cost {r['value']}"
    if r["function"].startswith("scrypt"):
        return f"$N=2^{{{int(math.log2(r['value']))}}}$"
    return f"{r['value']//1024} MiB"


lines=[]
for budget in (50,100,250):
    if lines: lines.append(r"\midrule")
    for r in (r for r in selected if r["budget_ms"] == budget):
        rate = f"{r['gpu_hps']:,.0f}" if r['gpu_hps'] != '' else "Unavailable"
        memory = f"{r['configured_memory_mib']:.0f}" if r['configured_memory_mib'] != '' else "---"
        lines.append(f"{budget} & {SHORT[r['function']]} & {setting_text(r)} & {r['server_ms']:.2f} & {memory} & {rate} \\\\")
table_start = [r'\begin{tabular}{rllrrr}', r'\toprule',
               r'Budget (ms) & Function & Selected setting & CPU time (ms) & Memory (MiB) & GPU rate (H/s) \\', r'\midrule']
(TAB / 'budget_table.tex').write_text(
    '\n'.join(table_start + lines + [r'\bottomrule', r'\end{tabular}']) + '\n',
    encoding='utf-8', newline='\n')
lines=[f"{r['budget_ms']} & {SHORT[r['function']]} & {r['seconds']/60:.2f} & {r['conditional_usd']:.3f} \\\\" for r in work]
table_start = [r'\begin{tabular}{rlrr}', r'\toprule',
               r'Budget (ms) & Function & Minutes & Cost (\$) \\', r'\midrule']
(TAB / 'work_table.tex').write_text(
    '\n'.join(table_start + lines + [r'\bottomrule', r'\end{tabular}']) + '\n',
    encoding='utf-8', newline='\n')

plt.rcParams.update({'font.family':'DejaVu Sans','font.size':8.5,'axes.labelsize':8.5,
                     'xtick.labelsize':7.5,'ytick.labelsize':7.5,'legend.fontsize':7.3,
                     'pdf.fonttype':42,'axes.spines.top':False,'axes.spines.right':False})


def finish(fig, name):
    fig.savefig(IMG/f'{name}.pdf', bbox_inches='tight', pad_inches=.025,
                metadata={'CreationDate': None, 'ModDate': None})
    fig.savefig(IMG/f'{name}.png', dpi=220, bbox_inches='tight', pad_inches=.025)
    plt.close(fig)


fig,ax=plt.subplots(figsize=(3.35,2.55),layout='constrained')
for i,fn in enumerate(NAMES):
    rows=[r for r in joined if r['function']==fn and r['gpu_hps']!='']
    if not rows: continue
    rows.sort(key=lambda r:r['server_ms'])
    ax.plot([r['server_ms'] for r in rows],[r['gpu_hps'] for r in rows],
            color=COLORS[i],marker=MARKERS[i],ms=4,lw=1,label=SHORT[fn])
ax.set(xscale='log',yscale='log',xlabel='CPU median time per hash (ms)',ylabel='Recorded GPU rate (H/s)')
ax.grid(True,which='major',color='#dddddd',lw=.5)
ax.legend(loc='upper right',frameon=False)
finish(fig,'measured_tradeoff')

fig,ax=plt.subplots(figsize=(3.35,2.55),layout='constrained')
for i in (2,3):
    fn=NAMES[i]; rows=[r for r in joined if r['function']==fn]
    ax.plot([r['configured_memory_mib'] for r in rows],[r['server_ms'] for r in rows],
            color=COLORS[i],marker=MARKERS[i],ms=4,lw=1,label=SHORT[fn])
ax.set(xscale='log',yscale='log',xlabel='Configured working memory (MiB)',ylabel='CPU median time per hash (ms)')
ax.grid(True,which='major',color='#dddddd',lw=.5)
ax.legend(loc='upper left',frameon=False)
finish(fig,'cpu_memory')

fig,ax=plt.subplots(figsize=(7,1.95))
ax.set(xlim=(0,1),ylim=(0,1));ax.axis('off')
boxes=[(.005,.34,.19,.34,'Inputs\n27 parameter settings\nSynthetic passwords'),
       (.255,.59,.215,.34,'CPU benchmark\nMedian hash time\nAdaptive repeat count'),
       (.255,.07,.215,.34,'GPU benchmark\n15 s run window\nMaximum status rate'),
       (.54,.34,.20,.34,'Join and validate\nMatch parameter keys\nRetain missing results'),
       (.80,.34,.195,.34,'Evaluate\nTested budget settings\nCurves and work costs')]
for x,y,w,h,label in boxes:
    ax.add_patch(Rectangle((x,y),w,h,facecolor='#f1f3f5',edgecolor='#4a4a4a',lw=.8))
    ax.text(x+w/2,y+h/2,label,ha='center',va='center',fontsize=8.3,linespacing=1.5)
for a,b in [((.195,.57),(.255,.75)),((.195,.45),(.255,.25)),((.47,.75),(.54,.57)),((.47,.25),(.54,.45)),((.74,.51),(.80,.51))]:
    ax.add_patch(FancyArrowPatch(a,b,arrowstyle='-|>',mutation_scale=8,color='#444444',lw=.8))
fig.subplots_adjust(left=0,right=1,top=1,bottom=0)
finish(fig,'pipeline')

print(json.dumps(summary,indent=2))
