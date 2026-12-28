"""The registered test with every fuzzer side by side, the own-key one included (post hoc). Reads results/holdout_*.csv, runs nothing.
Usage: python holdout_together.py"""
from config import ROOT
import csv
from collections import Counter
from pathlib import Path

HERE = ROOT
R = lambda f: list(csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8")))
judge = {r["id"]: r for r in R("holdout_judge")}
REPAIR = {"quantum-a80c17", "tetration-701ee9", "tetration-ca13a7"}
total = Counter()
for t in ("atlas", "coldai", "quantum", "tetration"):
    runs = {k: {r["id"]: {int(s) for s in r["seeds"].split()} for r in R(f"holdout_{t}_{k}")} for k in ("blind", "fields") + (("ownkey",) if t in ("quantum", "tetration") else ())}
    late = [r["id"] for r in R(f"holdout_{t}_ownkey") if r["status"] != "ran"] if "ownkey" in runs else []
    medusa = {r["id"] for r in R(f"holdout_{t}_medusa") if r["found"]}
    suite = {r["id"] for r in R(f"holdout_{t}_suite") if r["suite"] != "pass"} if "ownkey" in runs else set()
    c, ids = Counter(), []
    for r in R(f"holdout_{t}"):
        if r["status"] != "ran" or r["failed_valid"] != "0":
            continue
        i, by = r["id"], {x.split(":")[0] for x in r["caught_by"].split()}
        vec, field, blind = bool(by & {"r1", "r2", "r3"}), bool(runs["fields"][i]), bool(runs["blind"][i])
        if not (by or field or blind or i in suite or judge.get(i, {}).get("majority") == "CAN"):
            continue
        ids.append(i)
        own = bool(runs.get("ownkey", {}).get(i))
        three = field or blind or i in medusa
        c.update({"count": 1, "vectors": vec, "three fuzzers": three, "own-key": own, "own-key, not a repair": own and i not in REPAIR, "four fuzzers": three or own,
                  "vectors and three": vec or three, "vectors and four": vec or three or own, "own-key only, not vectors": own and not vec, "vectors, not four fuzzers": vec and not (three or own)})
        if own and not (vec or three): print("  only the own-key fuzzer:", i)
    if "ownkey" in runs:
        n = [sum(s in runs["ownkey"][i] for i in ids) for s in range(1, 11)]
        m = [sum(s in runs["ownkey"][i] or s in runs["fields"][i] for i in ids) for s in range(1, 11)]
        print(t, "own-key fuzzer per run", n, "mean", sum(n) / 10, "| with the field fuzzer of the same seed", m, "mean", sum(m) / 10, "| not finished:", [i for i in late if i in ids])
    print(t, dict(c)); total += c
print("all", dict(total))
