"""The table of the four new targets, from results/holdout_*.csv. A survivor counts when a detector catches it or two of the three judges say it can.
Usage: python holdout_summary.py"""
from config import ROOT
import csv
import random
from pathlib import Path

HERE = ROOT
R = lambda f: list(csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8")))
judge = {r["id"]: r for r in R("holdout_judge")} if (HERE / "results/holdout_judge.csv").exists() else {}
total, seeds_all = {}, [0] * 10
for t in ("atlas", "coldai", "quantum", "tetration"):
    rows = R(f"holdout_{t}")
    ran = [r for r in rows if r["status"] == "ran"]
    live = [r for r in ran if r["failed_valid"] == "0"]
    src = {r["id"]: {c.split(":")[0] for c in r["caught_by"].split()} for r in live}
    fz = {m: {r["id"]: set(r["seeds"].split()) for r in R(f"holdout_{t}_{m}")} for m in ("blind", "fields")}
    suite = {r["id"] for r in R(f"holdout_{t}_suite") if r["suite"] != "pass"} if t in ("quantum", "tetration") else set()
    S = dict(others={i for i in src if "others" in src[i]}, round1={i for i in src if "r1" in src[i]}, rounds12={i for i in src if src[i] & {"r1", "r2"}},
             rounds123={i for i in src if src[i] & {"r1", "r2", "r3"}}, blind_all={i for i in src if fz["blind"][i]}, fields_all={i for i in src if fz["fields"][i]}, suite=suite)
    known = set().union(*S.values())
    can = known | {i for i in src if judge.get(i, {}).get("majority") == "CAN"}
    seeds_all = [n + sum(str(i) in v for v in fz["fields"].values()) for i, n in enumerate(seeds_all, 1)]
    row = dict(sites=len(rows), compiled=len(ran), survive=len(live), can=len(can), shown=len(known), **{k: len(v) for k, v in S.items()},
               blind_mean=sum(len(v) for v in fz["blind"].values()) / 10, fields_mean=sum(len(v) for v in fz["fields"].values()) / 10,
               fields_min=min(sum(str(s) in v for v in fz["fields"].values()) for s in range(1, 11)), fields_max=max(sum(str(s) in v for v in fz["fields"].values()) for s in range(1, 11)),
               both=len(S["rounds123"] & S["fields_all"]), either=len(S["rounds123"] | S["fields_all"]), vectors_not_suite=len(S["rounds123"] - suite), suite_not_vectors=len(suite - S["rounds123"]))
    print(t, row)
    print("   missed by rounds 1 to 3:", {i: "+".join(k for k in ("others", "blind_all", "fields_all", "suite") if i in S[k]) or "judges" for i in sorted(can - S["rounds123"])})
    total = {k: total.get(k, 0) + v for k, v in row.items()}
total |= dict(fields_min=min(seeds_all), fields_max=max(seeds_all))
print("total", {k: round(v, 1) for k, v in total.items()}, "rounds 1 to 3:", f"{total['rounds123'] / total['can']:.1%}")
