"""What each caught mutant gets wrong, from the vector that catches it: results/auto_effect.csv.

A mutant takes the first class that applies, in the order below. The class says which kind of input is answered wrongly; it
does not say that a forgery is practical. Also splits the catches by reject and accept vectors.
Usage: python auto_effect.py"""
from config import ROOT
import csv
import json
import os
from collections import Counter
from pathlib import Path

HERE = ROOT
CLASSES = ("content", "norm or hash", "structure", "encoding", "valid rejected")
CONTENT = ("message", "root,", "key identifier", "randomizer", "chain value", "path node", "in range", "signature broken", "salt", "s2, one coefficient", "public key, one coefficient")
NORM = ("norm", "half is too long", "sample of 5q")
STRUCT = ("type", "leaf number 2^h", "levels", "level count", "24-byte", "32-byte", "cut after the upper")


def effect(check):
    if check.startswith("accept"):
        return "valid rejected"
    for name, keys in (("norm or hash", NORM), ("structure", STRUCT), ("content", CONTENT)):
        if any(k in check for k in keys):
            return name
    return "encoding"


def rd(f):
    p = HERE / "results" / f
    return {r["id"]: r for r in csv.DictReader(open(p, encoding="utf-8"))} if p.exists() else {}


if __name__ == "__main__":
    names = [v["check"] for f in ("check_vectors.json", "check_vectors_2.json") for v in json.loads((HERE / "vectors" / f).read_text())]
    out = []
    for t in ("lms", "fndsa", "falcon8"):
        runs = [rd(f"auto_{t}_checks{x}.csv") for x in ("", "_2", "_rejects", "_2_rejects")]
        base = rd(f"auto_{t}.csv")
        for i in runs[0]:
            hits = {x.split(":", 1)[1].replace("_", " ") for r in runs if i in r for k in ("accepted", "failed_valid") for x in r[i][k].split()}
            if hits:
                got = {effect(h) for h in hits}
                out.append(dict(target=t, id=i, operator=base[i]["operator"], effect=min(got, key=CLASSES.index), by_reject=any(not h.startswith("accept") for h in hits),
                                by_accept=any(h.startswith("accept") for h in hits), checks="; ".join(sorted(hits))))
    with open(HERE / "results/auto_effect.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, out[0].keys())
        w.writeheader()
        w.writerows(out)
    for t in ("lms", "fndsa", "falcon8", ""):
        r = [x for x in out if t in x["target"]]
        print(t or "all", len(r), {c: sum(x["effect"] == c for x in r) for c in CLASSES}, "only by accept vectors", sum(not x["by_reject"] for x in r))
    print(Counter((x["target"], x["operator"]) for x in out))
    print("checks by class:", {c: [n for n in names if effect(n) == c] for c in CLASSES})
