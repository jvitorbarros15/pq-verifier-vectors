"""Every number of the main results table, the class table and the fuzzer paragraph. Usage: python auto_tables.py (after judged.py)"""
from config import ROOT
import csv
from collections import Counter, defaultdict
from pathlib import Path

import auto_effect as E
from auto_fuzz import SIZE

HERE = ROOT
D = lambda f: {x["id"]: x for x in csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8"))}
J = {t: {i: x for i, x in D("judged").items() if x["target"] == t} for t in SIZE}
yes = lambda x, *ks: any(x[k] == "True" for k in ks)


def runs(t, mode):
    """id -> list of (seed, index in the seed) of the cases a mutant answers differently."""
    n = SIZE[t]
    rows = D(f"fuzz_{t}_{mode}")
    assert set(rows) == set(J[t]), (t, mode, len(rows), len(J[t]))
    assert all(x["status"] == "ran" for x in rows.values()), [i for i, x in rows.items() if x["status"] != "ran"]
    return {i: [divmod(int(k), n) for k in x["wrong"].split()] for i, x in rows.items()}


def effects(t):
    hits = defaultdict(set)
    for r in ("", "_2", "_3"):
        for tail in ("", "_rejects"):
            if (HERE / f"results/auto_{t}_checks{r}{tail}.csv").exists():
                for i, x in D(f"auto_{t}_checks{r}{tail}").items():
                    hits[i] |= {y.split(":", 1)[1].replace("_", " ") for k in ("accepted", "failed_valid") for y in x[k].split()}
    return {i: min(map(E.effect, h), key=E.CLASSES.index) for i, h in hits.items() if h}


def main():
    fuzz = {}
    for t in SIZE:
        for mode in ("blind", "fields"):
            if not (HERE / f"results/fuzz_{t}_{mode}.csv").exists():
                continue
            f = fuzz[t, mode] = runs(t, mode)
            can = {i for i in J[t] if yes(J[t][i], "can")}
            out = {i for i in f if f[i]} - can
            per = [sum(any(s == k for s, _ in f[i]) for i in can) for k in range(10)]
            small = [sum(any(s == k and j < SIZE[t] // 10 for s, j in f[i]) for i in can) for k in range(10)]
            union = {i for i in can if f[i]}
            r1 = {i for i in can if yes(J[t][i], "round1")}
            r12 = {i for i in can if yes(J[t][i], "round1", "round2")}
            print(f"{t} {mode}: mean {sum(per) / 10:.1f} range {min(per)}-{max(per)} | a tenth of the cases {sum(small) / 10:.1f} | all runs {len(union)} | round 1 misses {len(union - r1)} "
                  f"| rounds 1, 2 miss {sorted(union - r12)} | JUDGED EQUIVALENT BUT CAUGHT {sorted(out)}")
    for mode in ("blind", "fields"):
        ts = ("lms", "fndsa", "falcon8")
        if all((t, mode) in fuzz for t in ts):
            per = [sum(any(s == k for s, _ in w) for t in ts for i, w in fuzz[t, mode].items() if yes(J[t][i], "can")) for k in range(10)]
            print("first three", mode, sum(per) / 10, min(per), max(per), "union", sum(bool(w) for t in ts for i, w in fuzz[t, mode].items() if yes(J[t][i], "can")))
    for group in (("fndsa",), ("kbryan",), ("fndsa", "kbryan")):
        tab = defaultdict(Counter)
        for t in group:
            e = effects(t)
            for i, x in J[t].items():
                if yes(x, "can"):
                    c = e.get(i, "only shown by a caller's memory")
                    tab[c]["all"] += 1
                    tab[c]["others"] += yes(x, "third")
                    tab[c]["round 1"] += yes(x, "round1")
                    tab[c]["rounds 1, 2"] += yes(x, "round1", "round2")
                    if (t, "fields") in fuzz:
                        tab[c]["fields"] += len({s for s, _ in fuzz[t, "fields"][i]}) / 10
        print(group)
        for c in (*E.CLASSES, "only shown by a caller's memory"):
            print("  ", c, {k: round(v, 1) for k, v in tab[c].items()})


if __name__ == "__main__":
    main()
