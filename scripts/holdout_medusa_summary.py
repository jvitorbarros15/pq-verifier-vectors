"""What Medusa finds on the registered test, against the other detectors. Usage: python holdout_medusa_summary.py"""
from config import ROOT
import csv
from pathlib import Path

HERE = ROOT
R = lambda f: list(csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8")))
judge = {r["id"]: r["majority"] for r in R("holdout_judge")}
sets = {}
for t in ("atlas", "coldai", "quantum", "tetration"):
    if not (HERE / f"results/holdout_{t}_medusa.csv").exists():
        print(t, "not run yet")
        continue
    live = {r["id"]: r["caught_by"].split() for r in R(f"holdout_{t}") if r["status"] == "ran" and r["failed_valid"] == "0"}
    med = R(f"holdout_{t}_medusa")
    S = dict(vectors={i for i, c in live.items() if any(x[0] == "r" for x in c)}, others={i for i, c in live.items() if any(x.startswith("others") for x in c)},
             fields={r["id"] for r in R(f"holdout_{t}_fields") if r["seeds"] and r["id"] in live}, blind={r["id"] for r in R(f"holdout_{t}_blind") if r["seeds"] and r["id"] in live},
             suite={r["id"] for r in R(f"holdout_{t}_suite") if r["suite"] != "pass"} if t in ("quantum", "tetration") else set(), medusa={r["id"] for r in med if r["found"]})
    S["can"] = {i for i in live if judge.get(i) == "CAN"} | set().union(*(S[k] for k in ("vectors", "others", "fields", "blind", "suite")))
    assert {r["id"] for r in med} == S["can"] and S["medusa"] <= S["can"], (t, "Medusa ran on another list")
    S["none"] = S["can"] - set().union(*(S[k] for k in ("vectors", "others", "fields", "blind", "suite")))
    print(t, "calls", {r["calls"] for r in med}, {k: len(v) for k, v in S.items()})
    for k in S:
        sets.setdefault(k, set()).update(S[k])
m, v, f = sets["medusa"], sets["vectors"], sets["fields"]
print("total", {k: len(x) for k, x in sets.items()})
print("medusa and vectors", len(m & v), "medusa and fields", len(m & f), "vectors or medusa", len(v | m), "vectors or fields", len(v | f), "vectors or fields or medusa", len(v | f | m))
print("medusa, not vectors", sorted(m - v))
print("medusa, not fields", sorted(m - f))
print("fields, not medusa", sorted(f - m))
print("medusa among the ones nothing caught", sorted(m & sets["none"]))
print("still caught by nothing", sorted(sets["none"] - m))
