"""Counts for the paper from results/auto_*.csv. Usage: python auto_summary.py"""
import csv
import os
from collections import Counter

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rd(f):
    p = os.path.join(HERE, "results", f)
    return {r["id"]: r for r in csv.DictReader(open(p, encoding="utf-8"))} if os.path.exists(p) else None


hit = lambda r: bool(r["accepted"] or r["failed_valid"])
for t in ["lms", "fndsa", "falcon8"]:
    a, c1, c2, su = rd(f"auto_{t}.csv"), rd(f"auto_{t}_checks.csv"), rd(f"auto_{t}_checks_2.csv"), rd(f"auto_{t}_suite.csv")
    ran = [r for r in a.values() if r["status"] in ("ran", "same bytecode")]
    surv = set(c1)
    old = {i for i in surv if a[i]["accepted"]}
    by = lambda s: dict(Counter(k for i in s for k in {y.split(":")[0] for y in a[i]["accepted"].split()}))
    r1 = {i for i in surv if hit(c1[i])}
    r2 = {i for i in surv if hit(c2[i])}
    s = {i for i in surv if su and su.get(i, {"suite": "pass"})["suite"] != "pass"}
    print(f"== {t}: sites {len(a)}, compiled {len(ran)}, same bytecode {sum(r['status'] == 'same bytecode' for r in a.values())}, "
          f"caught by valid vectors {sum(bool(r['failed_valid']) for r in ran)}, survive {len(surv)}")
    print(f"   old failing vectors {len(old)} {by(old)}; round 1 {len(r1)}; old or round 1 {len(old | r1)}; round 1 or 2 {len(r1 | r2)}; any vector {len(old | r1 | r2)}")
    print(f"   suite {len(s)}; suite and vectors {len(s & (old | r1 | r2))}; suite only {len(s - old - r1 - r2)}; vectors only {len((old | r1 | r2) - s)}; neither {len(surv - s - old - r1 - r2)}")
    print(f"   by operator, neither: {dict(Counter(a[i]['operator'] for i in surv - s - old - r1 - r2))}")
h = rd("auto_lms_halmos.csv")
if h:
    print("halmos on lms survivors:", Counter(r["halmos"].split()[0] for r in h.values()))
