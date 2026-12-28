"""The registered test counted by source line, and without one verifier at a time. Reads results/holdout_*.csv, runs nothing.
Usage: python holdout_lines.py"""
from config import ROOT
import csv
from collections import defaultdict
from pathlib import Path

HERE = ROOT
R = lambda f: list(csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8")))
judge = {r["id"]: r for r in R("holdout_judge")}
VEC = {"r1", "r2", "r3"}
name = dict(atlas="Atlas", coldai="ColdAI", quantum="Cointrol", tetration="Tetration")
count, lines, rows = {}, defaultdict(list), []
for t in name:
    seeds = {r["id"]: len(r["seeds"].split()) for r in R(f"holdout_{t}_fields")}
    blind = {r["id"]: len(r["seeds"].split()) for r in R(f"holdout_{t}_blind")}
    suite = {r["id"] for r in R(f"holdout_{t}_suite") if r["suite"] != "pass"} if t in ("quantum", "tetration") else set()
    c = [0, 0, 0.0]
    for r in R(f"holdout_{t}"):
        if r["status"] != "ran" or r["failed_valid"] != "0":
            continue
        by = {x.split(":")[0] for x in r["caught_by"].split()}
        hit = bool(by & VEC)
        if not (by or seeds[r["id"]] or blind[r["id"]] or r["id"] in suite or judge.get(r["id"], {}).get("majority") == "CAN"):
            continue
        c = [c[0] + 1, c[1] + hit, c[2] + seeds[r["id"]] / 10]
        lines[t, r["line"]].append((r["operator"], hit, seeds[r["id"]] / 10))
    count[t] = c
print("mutants that count, caught by the vectors, field fuzzer mean:", {name[t]: (a, b, round(f, 1)) for t, (a, b, f) in count.items()})
A, B, C = (sum(c[i] for c in count.values()) for i in range(3))
print(f"all: {B} of {A} = {B / A:.0%}; field fuzzer {C:.1f} = {C / A:.0%}")
for t in name:
    a, b, f = (x - y for x, y in zip((A, B, C), count[t]))
    print(f"without {name[t]}: vectors {b} of {a} = {b / a:.0%}; field fuzzer {f:.1f} = {f / a:.0%}")
n = len(lines)
full = sum(all(h for _, h, _ in v) for v in lines.values())
some = sum(any(h for _, h, _ in v) for v in lines.values())
share = sum(sum(h for _, h, _ in v) / len(v) for v in lines.values())
fz = sum(sum(f for _, _, f in v) / len(v) for v in lines.values())
print(f"source lines that hold a mutant that counts: {n}; every mutant of the line caught: {full}; at least one: {some}; mean share per line: vectors {share / n:.0%}, field fuzzer {fz / n:.0%}")
for t in name:
    v = [x for (a, _), x in lines.items() if a == t]
    print(f"  {name[t]}: {len(v)} lines, all caught on {sum(all(h for _, h, _ in x) for x in v)}, some on {sum(any(h for _, h, _ in x) for x in v)}, mutants per line {min(map(len, v))} to {max(map(len, v))}")
