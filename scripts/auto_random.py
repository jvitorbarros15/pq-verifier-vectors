"""Counts for the blind-change baseline from results/auto_*_random.csv. Usage: python auto_random.py"""
from config import ROOT
import csv
from pathlib import Path

R = ROOT / "results"
rd = lambda f: {r["id"]: r for r in csv.DictReader(open(R / f, encoding="utf-8"))}
SIZES = {"lms": (47, 470), "fndsa": (38, 380), "falcon8": (21, 210)}
total = 0
for t, sizes in SIZES.items():
    if not (R / f"auto_{t}_random.csv").exists():
        continue
    r, old = rd(f"auto_{t}_random.csv"), rd(f"auto_{t}.csv")
    c = [rd(f"auto_{t}_checks{x}.csv") for x in ("", "_2")]
    ours = {i for k in c for i in k if k[i]["accepted"] or k[i]["failed_valid"]}
    first = {i for i in c[0] if c[0][i]["accepted"] or c[0][i]["failed_valid"]}
    n = lambda k: {i for i in r if any(int(x.split(":")[1].split("_")[0]) < k for x in r[i]["accepted"].split())}
    full = n(sizes[1])
    total += len(full)
    print(t, "survivors", len(r), "status", {x["status"] for x in r.values()}, "| caught by the first", sizes[0], ":", len(n(sizes[0])), "| by all", sizes[1], ":", len(full),
          "| not by round 1:", len(full - first), "| not by either round:", sorted(full - ours), "| also by existing failing vectors:", sum(bool(old[i]["accepted"]) for i in full))
print("all", total)
