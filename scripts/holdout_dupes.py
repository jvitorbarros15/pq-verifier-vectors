"""Edits of a new target that compile to the same bytecode as another edit. Usage: python holdout_dupes.py <target>. Writes results/holdout_<target>_code.csv"""
import csv
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import auto_mutants as A
import holdout as H

name = sys.argv[1]
t = H.ready(name)
one = t["cases"][0]
run = H.workers(name, "d", t, json.dumps(dict(n=1, valid=1, c0=one[3])))
pool = A.mutants(t)
with ThreadPoolExecutor(A.WORKERS) as ex:
    rows = [[f"{name}-{p[6]}", code] for p, (st, _, code) in zip(pool, ex.map(run, pool)) if st == "ran"]
with open(H.HERE / f"results/holdout_{name}_code.csv", "w", newline="", encoding="utf-8") as f:
    csv.writer(f).writerows([["id", "code"], *rows])
c = Counter(r[1] for r in rows)
print(name, "ran", len(rows), "different", len(c))
